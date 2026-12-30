import { spawn } from 'node:child_process';

/** Bound legacy MCP stdio framing. No shell is involved in starting a server. */
export class McpClient {
  constructor(command, args = [], options = {}) {
    this.pending = new Map(); this.seq = 0; this.buffer = ''; this.closed = false;
    this.timeoutMs = options.timeoutMs ?? 30000;
    this.child = spawn(command, args, { cwd: options.cwd, env: options.env ?? process.env, stdio: ['pipe', 'pipe', 'pipe'] });
    this.child.stdout.setEncoding('utf8');
    this.child.stdout.on('data', chunk => {
      this.buffer += chunk;
      if (Buffer.byteLength(this.buffer) > 8 * 1024 * 1024) { this.fail(new Error('MCP_FRAME_LIMIT')); this.close(); return; }
      let i;
      while ((i = this.buffer.indexOf('\n')) >= 0) {
        const line = this.buffer.slice(0, i); this.buffer = this.buffer.slice(i + 1);
        if (!line.trim()) continue;
        try {
          const message = JSON.parse(line);
          const pending = this.pending.get(message.id);
          if (!pending) continue;
          this.pending.delete(message.id); clearTimeout(pending.timer);
          message.error ? pending.reject(new Error(`MCP_RPC_ERROR: ${message.error.message}`)) : pending.resolve(message.result);
        } catch { this.fail(new Error('MCP_INVALID_JSON')); this.close(); }
      }
    });
    // Consume stderr without copying potentially sensitive backend diagnostics into the LLM context.
    this.child.stderr.on('data', () => {});
    this.child.stdin.on('error', err => this.fail(err));
    this.child.on('error', err => this.fail(err));
    this.child.on('exit', () => { this.closed = true; this.fail(new Error('MCP_EXITED')); });
  }
  /** Reject every outstanding request after transport failure. */
  fail(error) { for (const p of this.pending.values()) { clearTimeout(p.timer); p.reject(error); } this.pending.clear(); }
  /** Perform a bounded JSON-RPC request. Timed-out mutations must be reconciled, never blindly retried. */
  request(method, params = {}, timeoutMs = this.timeoutMs) {
    if (this.closed) return Promise.reject(new Error('MCP_CLOSED'));
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error(`MCP_TIMEOUT:${method}`)); }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  }
  /** Negotiate a protocol supported by the repository's SDK 1.x backend. */
  async connect() {
    const result = await this.request('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'devops-watch', version: '1.0.0' } });
    if (!['2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25'].includes(result.protocolVersion)) throw new Error('MCP_VERSION_UNSUPPORTED');
    this.child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
    return this;
  }
  /** Return the actual DevopsService ToolResult, not the outer MCP success flag. */
  async call(name, args = {}, timeoutMs) {
    const result = await this.request('tools/call', { name, arguments: args }, timeoutMs);
    if (result.isError) throw new Error(`MCP_TOOL_ERROR:${name}:${JSON.stringify(result.content).slice(0, 500)}`);
    if (result.structuredContent) return result.structuredContent;
    const text = (result.content ?? []).filter(c => c.type === 'text').map(c => c.text).join('\n');
    try { return JSON.parse(text); } catch { throw new Error(`MCP_TOOL_NOT_JSON:${name}`); }
  }
  /** Terminate this child, escalating if it ignores SIGTERM. */
  close() {
    if (this.closed) return;
    this.closed = true; this.fail(new Error('MCP_CLOSED')); this.child.stdin.end(); this.child.kill('SIGTERM');
    const timer = setTimeout(() => this.child.kill('SIGKILL'), 2000); timer.unref(); this.child.once('exit', () => clearTimeout(timer));
  }
}

/** Serve the intentionally narrow, legacy stdio MCP protocol used by CLI agents. */
export function serveStdio(dispatch, input = process.stdin, output = process.stdout) {
  let buffer = ''; let initialized = false;
  input.setEncoding('utf8');
  const send = value => output.write(JSON.stringify(value) + '\n');
  input.on('data', chunk => {
    buffer += chunk;
    if (Buffer.byteLength(buffer) > 1024 * 1024) { input.destroy(new Error('MCP_INPUT_LIMIT')); return; }
    let i;
    while ((i = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, i); buffer = buffer.slice(i + 1);
      if (!line.trim()) continue;
      void (async () => {
        let req;
        try { req = JSON.parse(line); } catch { send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }); return; }
        if (req.jsonrpc !== '2.0' || typeof req.method !== 'string' || Array.isArray(req)) { send({ jsonrpc: '2.0', id: req.id ?? null, error: { code: -32600, message: 'Invalid request' } }); return; }
        if (req.id === undefined) return;
        try {
          let result;
          if (req.method === 'initialize') { initialized = true; result = { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'devops-watch', version: '1.0.0' } }; }
          else if (req.method === 'ping') result = {};
          else if (!initialized) throw new Error('INITIALIZE_REQUIRED');
          else result = await dispatch(req.method, req.params ?? {});
          send({ jsonrpc: '2.0', id: req.id, result });
        } catch (error) { send({ jsonrpc: '2.0', id: req.id, error: { code: -32603, message: String(error.message).slice(0, 500) } }); }
      })();
    }
  });
}
