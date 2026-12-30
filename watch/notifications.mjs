import { randomUUID } from 'node:crypto';
import { TgAgentBridge, relayIdentity } from './tgagent.mjs';

/** Receipt identity includes relay binding and credential without persisting a secret. */
export const notificationIdentity = relayIdentity;
/** All Telegram delivery belongs to TgAgent, including the explicit local-agent path. */
export async function sendTelegram(config, message, options = {}) {
  const bridge = options.bridge ?? new TgAgentBridge(config, options);
  return bridge.notification({ eventId: options.eventId ?? `notification:${randomUUID()}`, summary: String(message).slice(0, 3800), priority: options.silent === true ? 'digest' : 'page', ...(options.test ? { test: true } : {}) });
}
export async function testNotifications(config, store, options = {}) {
  const identity = notificationIdentity(config, options.env);
  if (!identity) { const result = { status: 'blocked', reason: 'TGAGENT_TOKEN_NOT_CONFIGURED', testedAt: Date.now() }; store.set('notification-readiness', result); return result; }
  try {
    const receipt = await sendTelegram(config, `[${config.stand}] DevOps watch: overnight delivery test. No incident.`, { ...options, test: true });
    if (receipt.suppressed === true) { const result = { status: 'suppressed', reason: receipt.reason, identity, testedAt: Date.now(), acceptedByTelegram: false }; store.set('notification-readiness', result); return result; }
    const result = { status: 'passed', identity, testedAt: Date.now(), ...receipt, humanAcknowledgement: false };
    store.set('notification-readiness', result); return result;
  } catch (error) { const result = { status: 'failed', reason: error.message, testedAt: Date.now() }; store.set('notification-readiness', result); return result; }
}
export function assertNotificationReady(config, store, env = process.env, binding = null) {
  if (config.notifications.required !== undefined && typeof config.notifications.required !== 'boolean') throw new Error('CONFIG_NOTIFICATION_REQUIRED_INVALID');
  if (config.notifications.required === false) return { required: false, warning: 'NIGHT_PAGING_DISABLED_BY_OPERATOR' };
  const identity = notificationIdentity(config, env); const last = store.get('notification-readiness');
  if (!identity || last?.status !== 'passed' || last.identity !== identity || binding && (last.botKey !== binding.botKey || last.scopeKey !== binding.scopeKey)) throw new Error('ONCALL_NOT_READY: run notify-test for the configured TgAgent source');
  return last;
}
