#!/usr/bin/env node
import { serveStdio } from './rpc.mjs';

const url = new URL(process.env.DEVOPS_WATCH_RPC_URL ?? 'http://127.0.0.1:0/rpc');
if (!['127.0.0.1', '[::1]'].includes(url.hostname) || url.protocol !== 'http:' || url.pathname !== '/rpc' || !process.env.DEVOPS_WATCH_RPC_TOKEN) throw new Error('GATEWAY_REQUIRES_RUNNER_CAPABILITY');
serveStdio(async (method, params) => {
  if (!['tools/list', 'tools/call'].includes(method)) throw new Error('METHOD_NOT_SUPPORTED');
  const response = await fetch(url, { method: 'POST', headers: { authorization: `Bearer ${process.env.DEVOPS_WATCH_RPC_TOKEN}`, 'content-type': 'application/json' }, body: JSON.stringify({ method, params }), signal: AbortSignal.timeout(180000), redirect: 'error' });
  if (!response.ok) throw new Error(`RUNNER_RPC:${response.status}`);
  const value = await response.json();
  if (value.error) throw new Error(value.error); return value.result;
});
