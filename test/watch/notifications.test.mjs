import test from 'node:test';
import assert from 'node:assert/strict';
import { notificationIdentity, testNotifications, assertNotificationReady } from '../../watch/notifications.mjs';
const cfg = { stand: 'test', notifications: { required: true }, tgagent: { endpoint: 'http://127.0.0.1:3000', sourceId: 'test', tokenEnv: 'TOKEN' } };
const env = { TOKEN: 'test-token' };
const store = () => { const values = new Map(); return { get: k => values.get(k), set: (k,v) => values.set(k,v) }; };
test('notification test without relay credentials is blocked', async () => {
  const state=store(); const r=await testNotifications(cfg,state,{env:{}});
  assert.equal(r.status,'blocked'); assert.throws(()=>assertNotificationReady(cfg,state,{}), /ONCALL_NOT_READY/);
});
test('TgAgent real Telegram receipt is bound to configured source without exposing token', async () => {
  const state=store(); let sent; let url;
  const r=await testNotifications(cfg,state,{env,fetch:async (u,opt)=>{url=u;sent=JSON.parse(opt.body);return {ok:true,status:200,json:async()=>({acceptedByTelegram:true,messageIds:[42],scopeKey:'scope',botKey:'bot'})}}});
  assert.equal(r.status,'passed'); assert.equal(r.humanAcknowledgement,false); assert.equal(sent.test,true); assert.equal(sent.priority,'page');
  assert.equal(url,'http://127.0.0.1:3000/local/oncall/notifications/test');assert.equal(sent.chat_id,undefined);assert.equal(sent.scopeKey,undefined);
  assert.doesNotMatch(JSON.stringify(r), /test-token/); assert.deepEqual(assertNotificationReady(cfg,state,env).messageIds,[42]);
  assert.throws(()=>assertNotificationReady({...cfg,tgagent:{...cfg.tgagent,sourceId:'another'}},state,env), /ONCALL_NOT_READY/);
  assert.notEqual(notificationIdentity(cfg,env),notificationIdentity(cfg,{TOKEN:'rotated'}));
});
test('accepted queue event or malformed relay response does not prove Telegram delivery', async () => {
  for(const value of [{persisted:true},{acceptedByTelegram:true},{acceptedByTelegram:true,messageIds:['42'],scopeKey:'scope',botKey:'bot'}]){
    const state=store();assert.equal((await testNotifications(cfg,state,{env,fetch:async()=>({ok:true,status:200,json:async()=>value})})).status,'failed');
    assert.throws(()=>assertNotificationReady(cfg,state,env),/ONCALL_NOT_READY/);
  }
});
test('diagnostic-only paging opt-out must be explicit',()=>{
  assert.equal(assertNotificationReady({...cfg,notifications:{required:false}},store(),{}).required,false);
  assert.throws(()=>assertNotificationReady(cfg,store(),env),/ONCALL_NOT_READY/);
});

test('rerunning preflight after source bot/topic rebind cannot reuse an old Telegram receipt',async()=>{
  const state=store();await testNotifications(cfg,state,{env,bridge:{notification:async()=>({acceptedByTelegram:true,messageIds:[44],scopeKey:'old-topic',botKey:'old-bot'})}});
  state.set('readiness',{status:'passed',binding:{scopeKey:'new-topic',botKey:'new-bot'}});
  assert.throws(()=>assertNotificationReady(cfg,state,env,state.get('readiness').binding),/ONCALL_NOT_READY/);
  assert.throws(()=>assertNotificationReady(cfg,state,env,{scopeKey:'old-topic',botKey:'new-bot'}),/ONCALL_NOT_READY/);
  assert.throws(()=>assertNotificationReady(cfg,state,env,{scopeKey:'new-topic',botKey:'old-bot'}),/ONCALL_NOT_READY/);
  assert.equal(assertNotificationReady(cfg,state,env,{scopeKey:'old-topic',botKey:'old-bot'}).status,'passed');
});
