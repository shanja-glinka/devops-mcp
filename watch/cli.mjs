#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import { McpClient } from './rpc.mjs';
import { Store, acquireLock } from './store.mjs';
import { defaultConfig, loadConfig, Observability } from './observability.mjs';
import { Controller } from './controller.mjs';
import { Runner } from './runner.mjs';
import { onboard, approveActions } from './onboard.mjs';
import { checkCli, liveReadiness, integratedReadiness, assertReady } from './readiness.mjs';
import { startDaemon, stopDaemon } from './lifecycle.mjs';
import { evaluateAgent } from './evaluation.mjs';
import { listKnowledge, readKnowledge } from './knowledge.mjs';
import { TgAgentBridge } from './tgagent.mjs';
import { testNotifications } from './notifications.mjs';

/** Parse named CLI options without accepting arbitrary agent shell strings. */
function options(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 2) { if (!/^--[a-z-]+$/.test(argv[i]) || argv[i + 1] === undefined || argv[i + 1].startsWith('--')) throw new Error('EXPECTED_OPTION_VALUE'); out[argv[i].slice(2)] = argv[i + 1]; }
  return out;
}
async function main() {
  const [command = 'help', ...rest] = process.argv.slice(2); const args = options(rest);
  if (command === 'help' || !['init', 'onboard', 'approve', 'notify-test', 'preflight', 'evaluate', 'start', 'stop', 'knowledge', 'doctor', 'run', 'once', 'status', 'enqueue', 'reconcile'].includes(command)) {
    process.stdout.write('devops-watch onboard --project /repo --stand production --agent codex --config /private/watch.json [--url https://app/health] [--local true] [--execution-mode tgagent|local-agent] [--tgagent-endpoint http://127.0.0.1:PORT] [--tgagent-source SOURCE] [--tls-host example.com] [--domain example.com --rdap-url https://provider/domain/example.com] [--disk-device /dev/sda --disk-driver smartctl|nvme]\ndevops-watch preflight --config /private/watch.json --live true\ndevops-watch evaluate --config /private/watch.json\ndevops-watch notify-test --config /private/watch.json\ndevops-watch start|stop --config /private/watch.json\ndevops-watch approve --config /private/watch.json --actions exact-action-id\ndevops-watch knowledge [--id telemetry-loss]\ndevops-watch init --project /repo --stand production --config /private/watch.json\ndevops-watch doctor|run|once|status --config /private/watch.json\ndevops-watch enqueue --config /private/watch.json --file alert.json\ndevops-watch reconcile --config /private/watch.json --action <ledger-id>\n'); return;
  }
  if (command === 'knowledge') { process.stdout.write(JSON.stringify(args.id ? await readKnowledge(args.id) : await listKnowledge(), null, 2) + '\n'); return; }
  const file = path.resolve(args.config ?? './.devops-mcp/watch.json');
  if (command === 'onboard') { process.stdout.write(JSON.stringify(await onboard({ project: args.project, stand: args.stand, configFile: file, agent: args.agent ?? 'codex', url: args.url, local: args.local === 'true', executionMode: args['execution-mode'] ?? 'tgagent', tgagentEndpoint: args['tgagent-endpoint'], tgagentSource: args['tgagent-source'], tlsHost: args['tls-host'], domain: args.domain, rdapUrl: args['rdap-url'], diskDevice: args['disk-device'], diskDriver: args['disk-driver'] }), null, 2) + '\n'); return; }
  if (command === 'approve') { if (!args.actions) throw new Error('EXACT_ACTION_IDS_REQUIRED'); process.stdout.write(JSON.stringify(await approveActions(file, args.actions)) + '\n'); return; }
  if (command === 'init') {
    if (!args.project || !args.stand) throw new Error('INIT_REQUIRES_PROJECT_AND_STAND');
    const cfg = defaultConfig(args.project, args.stand); if (args['execution-mode']) { cfg.executionMode = args['execution-mode']; cfg.observeOnly = cfg.executionMode === 'tgagent'; } if (args['tgagent-endpoint']) cfg.tgagent.endpoint = args['tgagent-endpoint']; if (args['tgagent-source']) cfg.tgagent.sourceId = args['tgagent-source']; if (args.agent) { cfg.agent.kind = args.agent; cfg.agent.executable = args.agent; }
    await fs.mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
    await fs.writeFile(file, JSON.stringify(cfg, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
    process.stdout.write(`Created ${file}. Configure sources, checks and preapproved actions; run doctor. No server changed.\n`); return;
  }
  const cfg = await loadConfig(file);
  if (command === 'stop') { process.stdout.write(JSON.stringify(await stopDaemon(cfg)) + '\n'); return; }
  if (command === 'start') { const view = new Store(cfg.stateDir, { readOnly: true }); try { await assertReady(cfg, view); } finally { view.close(); } process.stdout.write(JSON.stringify(await startDaemon(cfg)) + '\n'); return; }
  if (command === 'status') { const view = new Store(cfg.stateDir, { readOnly: true }); try { process.stdout.write(JSON.stringify({ ...view.summary(), executionMode: cfg.executionMode, remoteControl: view.get('remoteControl'), lastPoll: view.get('lastPoll'), lastForward: view.get('lastForward'), lastForwardError: view.get('lastForwardError'), coverage: view.get('latest')?.coverage, readiness: view.get('readiness'), notifications: view.get('notification-readiness') }, null, 2) + '\n'); } finally { view.close(); } return; }
  const unlock = acquireLock(cfg.stateDir); const store = new Store(cfg.stateDir); let core; let runner;
  try {
    const binding = { stand: cfg.stand, projectRoot: cfg.projectRoot };
    const oldBinding = store.get('binding');
    if (oldBinding && JSON.stringify(oldBinding) !== JSON.stringify(binding)) throw new Error('STATE_BELONGS_TO_ANOTHER_STAND_OR_PROJECT');
    store.set('binding', binding);
    if (command === 'run') await assertReady(cfg, store);
    if (command === 'notify-test') { const result = await testNotifications(cfg, store); process.stdout.write(JSON.stringify(result, null, 2) + '\n'); if (result.status !== 'passed') process.exitCode = 2; return; }
    if (command === 'evaluate') { if (cfg.executionMode === 'tgagent') { process.stdout.write(JSON.stringify({ status: 'not-applicable', executionMode: 'tgagent', reason: 'Agent execution and evaluation belong to the bound TgAgent session.' }) + '\n'); return; } const result = await evaluateAgent(cfg); process.stdout.write(JSON.stringify(result, null, 2) + '\n'); if (result.status !== 'passed') process.exitCode = 2; return; }
    if (command === 'enqueue') {
      const value = JSON.parse(await fs.readFile(args.file, 'utf8'));
      const controller = new Controller(cfg, null, store, null);
      if (!value.id || typeof value.message !== 'string') throw new Error('INVALID_ALERT_SCHEMA');
      controller.ingest({ ...value, evidence: [] }); process.stdout.write('Alert persisted.\n'); return;
    }
    core = await new McpClient(cfg.core.command, cfg.core.args, { cwd: cfg.projectRoot, env: { ...process.env, DEVOPS_WORKSPACE_ROOT: cfg.projectRoot } }).connect();
    const tools = await core.request('tools/list');
    if (!tools.tools.some(t => t.name === 'ops.run')) throw new Error('CORE_NOT_READY: bootstrap the project with devops.install and enable ops.run in the normal MCP client');
    const obs = new Observability(cfg, core, store); const control = new Controller(cfg, core, store, obs);
    if (command === 'preflight') {
      if (cfg.executionMode === 'tgagent') {
        const result = args.live === 'true' ? await integratedReadiness(cfg, store, obs) : { status: 'not-run', executionMode: 'tgagent', reason: 'Use --live true to verify real MCP collection and TgAgent binding.' };
        process.stdout.write(JSON.stringify(result, null, 2) + '\n'); if (result.status !== 'passed') process.exitCode = 2; return;
      }
      const cli = await checkCli(cfg);
      let live = { status: 'not-run', liveModel: false };
      if (args.live === 'true' && cli.ok) { runner = new Runner({ ...cfg, ingress: { ...cfg.ingress, port: 0 } }, control, store, obs); await runner.listen(); live = await liveReadiness(cfg, runner, store, obs, cli); }
      else if (args.live === 'true') live = { status: 'blocked', reason: cli.error, liveModel: false };
      const result = { cli, live, productionIncidentValidation: 'not-implied-by-handshake' };
      process.stdout.write(JSON.stringify(result, null, 2) + '\n');
      if (!cli.ok || args.live === 'true' && live.status !== 'passed') process.exitCode = 2;
      return;
    }
    if (command === 'doctor') {
      const [doctor, registry] = await Promise.all([core.call('devops.doctor', { stand: cfg.stand }), obs.discover()]);
      let tgagent; try { tgagent = { status: 'ready', ...await new TgAgentBridge(cfg).ready() }; } catch (error) { tgagent = { status: 'blocked', reason: error.message }; }
      process.stdout.write(JSON.stringify({ doctor, registry, executionMode: cfg.executionMode, tgagent, supportedAgent: cfg.executionMode === 'local-agent' ? cfg.agent.kind : 'bound TgAgent session', agentAuthNotTested: cfg.executionMode === 'local-agent', ingressConfigured: !!process.env[cfg.ingress.tokenEnv], enabledActions: cfg.actions.filter(a => a.enabled).map(a => a.id), configuredChecks: cfg.checks.map(c => ({ id: c.id, type: c.type })) }, null, 2) + '\n'); return;
    }
    if (command === 'reconcile') { process.stdout.write(JSON.stringify(await control.reconcile(args.action), null, 2) + '\n'); return; }
    if (!cfg.observeOnly && cfg.actions.some(a => a.enabled)) {
      const safety = await core.call('safety.get');
      if (safety.data?.mode !== 'standard') throw new Error('PREAPPROVED_ACTIONS_REQUIRE_OPERATOR_CONFIGURED_STANDARD_MODE');
    }
    runner = new Runner(cfg, control, store, obs);
    const stop = () => { runner.stopped = true; runner.abort.abort(); }; process.once('SIGINT', stop); process.once('SIGTERM', stop);
    await runner.run(command === 'once');
  } finally { if (runner) await runner.close(); core?.close(); store.close(); unlock(); }
}
main().catch(error => { process.stderr.write(`devops-watch: ${error.message}\n`); process.exitCode = 1; });
