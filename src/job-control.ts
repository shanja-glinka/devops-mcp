// Runs once on the execution host per control request. Only the requested page
// or state crosses the transport, even during long polls and literal searches.
export const CONTROL = String.raw`
import codecs,contextlib,fcntl,json,os,pathlib,stat,subprocess,sys,time

p=json.load(sys.stdin)
base=pathlib.Path(os.environ.get('DEVOPS_MCP_OPERATION_DIR',str(pathlib.Path.home()/'.devops-mcp'/'operations')))
root=base/p['namespace']/p['operation_id']
active=('starting','running')
complete=('succeeded','failed','timed_out','cancelled')

def write(name,value):
 f=root/name;f.write_text(value);os.chmod(f,0o600)

def start():
 root.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
 if root.parent.is_symlink() or base.is_symlink():raise ValueError('Unsafe operation directory.')
 try:root.mkdir(mode=0o700)
 except FileExistsError:return
 fd=open_job()
 try:
  with job_lock(fd,True):launch()
 finally:os.close(fd)

def launch():
 os.umask(0o077)
 write('request.json',json.dumps(p['request']));write('command.sh',p['request']['command']);write('stdin',p['request'].get('stdin',''))
 write('stdout','');write('stderr','');write('worker.py',p['worker'])
 write('state.json',json.dumps({'status':'starting','launcher_pid':os.getpid(),'created_at':time.time(),'effects':'unknown'}))
 child=subprocess.Popen([sys.executable,str(root/'worker.py'),str(root)],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True,close_fds=True)
 write('launcher.json',json.dumps({'pid':child.pid}))

def open_job():
 flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
 fd=os.open(base,flags)
 for name in (p['namespace'],p['operation_id']):
  try:child=os.open(name,flags,dir_fd=fd)
  finally:os.close(fd)
  fd=child
 return fd

def regular(name):
 try:info=os.stat(name,dir_fd=job,follow_symlinks=False)
 except FileNotFoundError:return None
 if not stat.S_ISREG(info.st_mode):raise ValueError('Unsafe operation file: '+name)
 return info

def read_file(name):
 fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=job)
 if not stat.S_ISREG(os.fstat(fd).st_mode):
  os.close(fd);raise ValueError('Unsafe operation file: '+name)
 return os.fdopen(fd,'rb')

def cleanup(state):
 if state['status'] not in complete:
  return dict(state,cleanup_error='Only completed operations can be cleaned up.')
 # Keep the state and receipt as permanent idempotency records. Mark removal
 # first so an interrupted cleanup never reports a partial stream as complete.
 names=[name for name in ('stdout','stderr','worker.py','launcher.json','cancel','request.json','stdin','command.sh') if regular(name)]
 changed=bool(names)
 if not regular('output.removed'):
  os.close(os.open('output.removed',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=job))
  changed=True
 for name in names:os.unlink(name,dir_fd=job)
 return dict(state,output_removed=True,changed=changed)

def check_supervisor(state):
 try:
  pid=state.get('pid')
  if not pid:
   if regular('launcher.json'):
    with read_file('launcher.json') as file:pid=json.load(file)['pid']
   else:pid=state['launcher_pid']
  os.kill(pid,0)
  if state['status']=='running':
   proc=pathlib.Path('/proc')/str(pid)/'cmdline'
   command=proc.read_bytes().decode(errors='replace') if proc.exists() else subprocess.check_output(['ps','-p',str(pid),'-o','command='],text=True,stderr=subprocess.DEVNULL)
   if str(root/'worker.py') not in command:state.update(status='unknown',error='Operation supervisor identity no longer matches the completion record.')
 except (ProcessLookupError,subprocess.CalledProcessError):
  state.update(status='unknown',error='Operation supervisor exited without a completion record.')

def page(file,size,offset,length,finished,tail=False):
 if tail:offset=max(0,size-length)
 file.seek(offset)
 data=file.read(min(length,max(0,size-offset)))
 if tail and offset:
  # A UTF-8 scalar has at most three continuation bytes. Leave malformed
  # input beyond that to the same replacement decoder as ordinary pages.
  skip=0
  while skip<min(3,len(data)) and data[skip]&0xc0==0x80:skip+=1
  data=data[skip:];offset+=skip
 decoder=codecs.getincrementaldecoder('utf-8')('replace')
 text=decoder.decode(data,final=finished and offset+len(data)>=size)
 end=offset+len(data)-len(decoder.getstate()[0])
 return {'content':text,'offset':offset,'next_offset':end,'total_bytes':size,'eof':finished and end>=size,'at_current_end':offset+len(data)>=size}

def find(file,offset,size,needle,scan_deadline):
 # Overlap preserves literals spanning chunks or separate long polls.
 # Return a continuation before the 30s transport timeout on large files.
 while offset+len(needle)<=size:
  if time.monotonic()>=scan_deadline:return offset,False,False
  file.seek(offset)
  data=file.read(min(size-offset,max(262144,len(needle)*2)))
  index=data.find(needle)
  if index>=0:return offset+index,True,True
  if len(data)<len(needle):break
  offset+=len(data)-len(needle)+1
 return offset,False,True

@contextlib.contextmanager
def job_lock(fd,exclusive):
 # The worker replaces state.json atomically. Lock the job directory before
 # opening each snapshot so cleanup also excludes readers of the old inode
 # and the launcher publishing its final metadata after spawning the worker.
 fcntl.flock(fd,fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
 try:yield
 finally:fcntl.flock(fd,fcntl.LOCK_UN)

@contextlib.contextmanager
def snapshot(action):
 with job_lock(job,action=='cleanup'):
  try:record=read_file('state.json')
  except FileNotFoundError:
   # A concurrent controller can open a newly created job directory before
   # the launcher acquires its lock. No control mutation is safe yet.
   yield None
   return
  with record:yield record

def control():
 action=p['action']
 scan_deadline=time.monotonic()+26
 deadline=time.monotonic()+p.get('wait_ms',0)/1000
 delay=0.05
 offset=p.get('offset',0)
 needle=p.get('match','').encode()
 previous=None
 while True:
  with snapshot(action) as record:
   if record is None:return {'status':'not_found','effects':'unknown','error':'Operation state is not available yet.'}
   state=json.load(record)
   if action=='cleanup':return cleanup(state)
   finished=state['status'] in complete
   if finished and regular('output.removed'):
    if action=='output':return {'operation_status':state['status'],'output_removed':True,'error':'Operation output has been removed.'}
    return dict(state,output_removed=True,directory=str(root))
   expired=time.monotonic()>=deadline
   if state['status'] in active and (expired or previous is None):
    check_supervisor(state)
    if state['status']=='unknown':
     # A racing final save supersedes a supervisor disappearance.
     if os.fstat(record.fileno()).st_ino!=regular('state.json').st_ino:continue
   if action=='cancel' and state['status'] in active:
    os.close(os.open('cancel',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600,dir_fd=job))
    state['cancel_requested']=True
   ready=expired or state['status'] not in active
   if action=='output':
    with read_file(p['stream']) as file:
     size=os.fstat(file.fileno()).st_size
     if size!=previous or ready:
      found=drained=True
      if needle:offset,found,drained=find(file,offset,size,needle,scan_deadline)
      if found:
       output=page(file,size,offset,p['length'],finished,p.get('tail'))
      else:
       end=max(offset,size) if finished and drained else offset
       output=dict(content='',offset=offset,next_offset=end,total_bytes=size,eof=finished and drained,at_current_end=drained)
      if needle:output['match_found']=found
      if ready or not drained or output['content']:
       return dict(output,operation_status=state['status'])
     previous=size
   elif ready:
    state['directory']=str(root)
    for name in ('stdout','stderr'):
     with read_file(name) as file:
      size=os.fstat(file.fileno()).st_size
      state[name+'_bytes']=size
      if not p.get('compact'):
       output=page(file,size,0,p['length'],finished)
       state[name]=output['content'];state[name+'_truncated']=output['next_offset']<size
    return state
   else:previous=state['status']
  time.sleep(max(0,min(delay,deadline-time.monotonic())))
  delay=min(0.25,delay*1.5)

try:
 if p['action']=='start':start()
 try:job=open_job()
 except FileNotFoundError:print(json.dumps({'status':'not_found','effects':'unknown'}));sys.exit(0)
 print(json.dumps(control()))
except Exception as error:
 print(json.dumps({'status':'unknown','error':str(error),'effects':'unknown'}))
`;
