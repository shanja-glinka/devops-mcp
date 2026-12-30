import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { expiryResult, tlsExpiry, rdapExpiry, parseRdap, parseDiskHealth, diskHealth, validateProactive } from '../../watch/proactive.mjs';
import { defaultConfig, evaluate, Observability } from '../../watch/observability.mjs';
const now = Date.parse('2026-10-01T00:00:00Z');
const expiry = days => new Date(now + days * 86400000).toISOString();
const state = () => { const values=new Map();return {get:(k,d)=>values.has(k)?values.get(k):d,set:(k,v)=>values.set(k,v)}; };
test('TLS expiry warns before threshold and rejects unverifiable peer',async()=>{
  let opts;let destroyed=0;
  const connect=(o,cb)=>{opts=o;const socket=new EventEmitter();socket.authorized=true;socket.getPeerCertificate=()=>({valid_to:expiry(20)});socket.destroy=()=>{destroyed++;};queueMicrotask(cb);return socket;};
  const result=await tlsExpiry({host:'example.com',warnDays:30},{connect,now});assert.equal(result.ok,false);assert.equal(result.daysRemaining,20);assert.equal(result.severity,'warning');assert.equal(opts.rejectUnauthorized,true);assert.equal(opts.servername,'example.com');assert.equal(destroyed,1);
  const bad=await tlsExpiry({host:'example.com'},{now,connect:(_o,_cb)=>{const socket=new EventEmitter();socket.destroy=()=>{};queueMicrotask(()=>socket.emit('error',{code:'CERT_HAS_EXPIRED'}));return socket;}});assert.equal(bad.ok,false);assert.equal(bad.error,'CERT_HAS_EXPIRED');
  assert.equal(expiryResult(expiry(-1),30,now).severity,'critical');assert.equal(expiryResult(expiry(40),30,now).ok,true);
});
test('registration expiry requires actual provider domain and expiration data',()=>{
  const c={domain:'example.com',warnDays:30};assert.equal(parseRdap({ldhName:'EXAMPLE.COM',events:[{eventAction:'expiration',eventDate:expiry(10)}]},c,now).ok,false);
  assert.equal(parseRdap({ldhName:'example.com',events:[]},c,now).coverageGap,'registration-expiry-hidden-or-unavailable');
  assert.equal(parseRdap({ldhName:'another.com',events:[{eventAction:'expiration',eventDate:expiry(50)}]},c,now).coverageGap,'rdap-domain-mismatch');
});
test('RDAP adapter bounds responses, avoids redirects and uses strict HTTPS',async()=>{
  let opts;let path;
  const request=(u,o,cb)=>{path=u;opts=o;const req=new EventEmitter();req.destroy=()=>{};req.end=()=>queueMicrotask(()=>{const response=new EventEmitter();response.statusCode=200;response.resume=()=>{};cb(response);response.emit('data',Buffer.from(JSON.stringify({ldhName:'example.com',events:[{eventAction:'expiration',eventDate:expiry(10)}]})));response.emit('end');});return req;};
  const check={domain:'example.com',rdapUrl:'https://registrar.example/rdap/domain/example.com',warnDays:30};const value=await rdapExpiry(check,{request,now});assert.equal(value.daysRemaining,10);assert.equal(opts.rejectUnauthorized,true);assert.equal(path,check.rdapUrl);
  const redirect=await rdapExpiry(check,{request:(u,o,cb)=>{const req=new EventEmitter();req.destroy=()=>{};req.end=()=>queueMicrotask(()=>cb({statusCode:302,resume(){}}));return req;}});assert.equal(redirect.coverageGap,'rdap-http-302');
});
test('SMART and NVMe report failure or explicit gaps, never hidden/unreadable healthy',()=>{
  assert.equal(parseDiskHealth({smart_status:{passed:true},smartctl:{exit_status:0}}).ok,true);
  assert.equal(parseDiskHealth({smart_status:{passed:false},smartctl:{exit_status:8}}).ok,false);
  assert.equal(parseDiskHealth({smart_status:{passed:true},smartctl:{exit_status:64}}).ok,false);
  assert.equal(parseDiskHealth({smart_status:{passed:true},smartctl:{exit_status:2}}).coverageGap,'smart-unreadable-or-unsupported');
  assert.ok(parseDiskHealth({}).coverageGap);assert.equal(parseDiskHealth({critical_warning:1,media_errors:0},'nvme').ok,false);assert.equal(parseDiskHealth({critical_warning:0,media_errors:3},'nvme').ok,false);assert.ok(parseDiskHealth({critical_warning:0},'nvme').coverageGap);
});
test('disk-health fixed read-only commands pin stand through MCP and parse nonzero failure',async()=>{
  let seen;const obs={cfg:{stand:'production'},core:{call:async(tool,args)=>{seen={tool,args};return {ok:false,data:{stdout:JSON.stringify({smart_status:{passed:false},smartctl:{exit_status:8}})}};}}};
  const result=await diskHealth({device:'/dev/sda'},obs);assert.equal(result.ok,false);assert.equal(result.smartPassed,false);assert.equal(result.vantage,'stand');assert.equal(seen.tool,'ops.run');assert.equal(seen.args.stand,'production');assert.equal(seen.args.command,"smartctl -a -j '/dev/sda'");assert.equal(seen.args.sudo,false);
  obs.core.call=async(tool,args)=>{seen={tool,args};return {ok:true,data:{stdout:JSON.stringify({critical_warning:0,media_errors:0})}};};assert.equal((await diskHealth({device:'/dev/nvme0n1',driver:'nvme'},obs)).ok,true);assert.equal(seen.args.command,"nvme smart-log -o json '/dev/nvme0n1'");
  obs.core.call=async()=>({ok:false,data:{stdout:'provider hides SMART'}});assert.ok((await diskHealth({device:'/dev/sda'},obs)).coverageGap);
});
test('operator-only proactive inputs reject arbitrary disk commands and absent RDAP identity',()=>{
  assert.throws(()=>validateProactive({type:'disk-health',device:'/dev/sda;rm /'}),/DISK_HEALTH/);
  assert.throws(()=>validateProactive({type:'domain-expiry',domain:'example.com',rdapUrl:'http://provider.example/rdap'}),/RDAP_URL/);
  assert.throws(()=>validateProactive({type:'tls',host:'bad\ncommand'}),/TLS_INVALID/);
});
test('health degradation and missing hardware coverage surface separately; unknown never resolves fault',()=>{
  const cfg=defaultConfig('/tmp','test');cfg.thresholds.consecutiveSamples=1;cfg.checks=[{id:'disk',type:'disk-health',device:'/dev/sda'}];const store=state();
  const snap=check=>({observedAt:Date.now(),checks:[{id:'disk',...check}],sources:[],evidence:[],signals:{filesystems:[],inodes:[],memoryAvailablePercent:50}});
  assert.ok(evaluate(cfg,store,snap({ok:false,severity:'critical'})).some(e=>e.kind==='storage-error'&&e.status==='firing'));
  const missing=evaluate(cfg,store,snap({ok:false,coverageGap:'provider-hidden'}));assert.ok(missing.some(e=>e.kind==='telemetry-gap'));assert.equal(store.get('rule:check:disk').active,true);
  const recovered=evaluate(cfg,store,snap({ok:true}));assert.ok(recovered.some(e=>e.kind==='storage-error'&&e.status==='resolved'));assert.ok(recovered.some(e=>e.kind==='telemetry-gap'&&e.status==='resolved'));
});
test('configured disk adapter is real Observability consumer and poll coverage includes unavailable health',async()=>{
  const cfg=defaultConfig('/tmp','test');cfg.sources=[];cfg.checks=[{id:'disk',type:'disk-health',device:'/dev/sda'}];const store=state();store.set('registry',{discoveredAt:Date.now(),sources:[]});
  const obs=new Observability(cfg,{call:async()=>({ok:false,data:{stdout:'not available'}})},store);obs.command=async c=>c==='cat /proc/meminfo'?'MemTotal: 100 kB\nMemAvailable: 50 kB\n':'Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda 100 20 80 20% /';
  const result=await obs.poll();assert.equal(result.coverage,'partial');assert.ok(result.checks[0].coverageGap);
});

test('registry WHOIS pins domain, provider and expiry; rejects partial or hostile responses', async () => {
  const { parseWhois, whoisExpiry } = await import('../../watch/proactive.mjs');
  const check = { type:'domain-whois', domain:'xn--k1agehdd.xn--p1ai', warnDays:30 };
  const body = `domain: XN--K1AGEHDD.XN--P1AI\npaid-till: ${expiry(10).replace('.000Z','Z')}\n`;
  assert.equal(parseWhois(body,check,now).daysRemaining,10);
  assert.ok(parseWhois(body.replace('K1AGEHDD','OTHER'),check,now).coverageGap);
  assert.ok(parseWhois(body+body,check,now).coverageGap);
  assert.ok(parseWhois('domain: xn--k1agehdd.xn--p1ai\n',check,now).coverageGap);
  assert.throws(()=>validateProactive({...check,domain:'example.ru\r\nother.ru'}));
  assert.throws(()=>validateProactive({...check,domain:'example.com'}));
  let destination; let query;
  const result=await whoisExpiry(check,{now,connect:(address,cb)=>{
    destination=address; const sock=new EventEmitter();sock.destroy=()=>{};
    sock.write=value=>{query=value; sock.emit('data',Buffer.from(body));sock.emit('end');};
    queueMicrotask(cb);return sock;
  }});
  assert.deepEqual(destination,{host:'whois.tcinet.ru',port:43});
  assert.equal(query,check.domain+'\r\n');assert.equal(result.daysRemaining,10);assert.equal(result.authenticated,false);
  const over=await whoisExpiry(check,{connect:(_address,cb)=>{
    const sock=new EventEmitter();sock.destroy=()=>{};sock.write=()=>sock.emit('data',Buffer.alloc(65537));queueMicrotask(cb);return sock;
  }});assert.equal(over.coverageGap,'whois-response-limit');
});
