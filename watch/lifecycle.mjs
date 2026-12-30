import fs from 'node:fs/promises';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { WATCH_ROOT, sleep } from './observability.mjs';

/** Start a real persistent process; return only after that exact process reports a completed poll. */
export async function startDaemon(config) {
  await fs.mkdir(config.stateDir, { recursive: true, mode: 0o700 });
  const file = path.join(config.stateDir, 'daemon.log');
  const existing = await fs.lstat(file).catch(e => { if(e.code !== 'ENOENT') throw e; return null; });
  if (existing && (!existing.isFile() || existing.isSymbolicLink())) throw new Error('DAEMON_LOG_UNSAFE');
  const log = await fs.open(file, 'a', 0o600);
  const startedAt = Date.now();
  const child = spawn(process.execPath, [path.join(WATCH_ROOT, 'cli.mjs'), 'run', '--config', config.configFile], { cwd: WATCH_ROOT, env: process.env, detached: true, stdio: ['ignore', log.fd, log.fd] });
  let error; let exited = false; child.on('error', e => { error = e; }); child.on('exit', () => { exited = true; });
  await log.close();
  for (let n = 0; n < 90; n++) {
    if (error || exited) throw new Error(`DAEMON_START_FAILED: inspect ${file}`);
    try {
      const state = JSON.parse(await fs.readFile(path.join(config.stateDir, 'daemon.json'), 'utf8'));
      if (state.pid === child.pid && (state.lastPoll >= startedAt || state.remoteControl?.available === true && state.remoteControl.watchEnabled === false && state.remoteControl.checkedAt >= startedAt) && state.stand === config.stand && state.configFile === config.configFile && Date.now() - state.updatedAt < 10000) {
        child.unref(); return { running: true, pid: child.pid, lastPoll: state.lastPoll, remoteControl: state.remoteControl, executionMode: state.executionMode, lastForward: state.lastForward, coverage: state.coverage, stateDir: config.stateDir, log: file };
      }
    } catch {}
    await sleep(1000);
  }
  try { process.kill(child.pid, 'SIGTERM'); } catch {}
  throw new Error(`DAEMON_START_NOT_CONFIRMED: inspect ${file}`);
}
/** Stop only a process whose loopback health nonce matches protected local daemon state. */
export async function stopDaemon(config) {
  const state = JSON.parse(await fs.readFile(path.join(config.stateDir, 'daemon.json'), 'utf8'));
  if (!Number.isInteger(state.pid) || state.pid <= 0 || state.stand !== config.stand || state.configFile !== config.configFile) throw new Error('DAEMON_IDENTITY_MISMATCH');
  const url = new URL(state.url);
  if (!['127.0.0.1', '[::1]'].includes(url.hostname) || url.protocol !== 'http:') throw new Error('DAEMON_URL_INVALID');
  const reply = await fetch(`${state.url}/health`, { signal: AbortSignal.timeout(2000), redirect: 'error' });
  const data = await reply.json();
  if (data.instance !== state.instance || data.pid !== state.pid) throw new Error('DAEMON_IDENTITY_MISMATCH');
  process.kill(state.pid, 'SIGTERM');
  for (let i = 0; i < 40; i++) {
    try { process.kill(state.pid, 0); } catch (e) { if (e.code === 'ESRCH') return { stopped: true, pid: state.pid }; throw e; }
    await sleep(250);
  }
  return { stopped: false, signalSent: true, message: 'Shutdown still in progress; no forced kill or lock removal performed.' };
}
