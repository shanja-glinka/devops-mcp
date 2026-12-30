import assert from "node:assert/strict";
import test from "node:test";

import {
  rememberHostKey,
  normalizeSshHostFingerprint,
  sshHostFingerprint,
  verifySshHostFingerprint
} from "../src/ssh-host-key.js";

test("SSH host-key pins use OpenSSH SHA-256 fingerprints and compare exactly", () => {
  const key = Buffer.from("synthetic ssh host key fixture");
  const fingerprint = sshHostFingerprint(key);
  assert.match(fingerprint, /^SHA256:[A-Za-z0-9+/]{43}$/);
  assert.equal(normalizeSshHostFingerprint(`${fingerprint}=`), fingerprint);
  assert.equal(verifySshHostFingerprint(fingerprint, key), true);
  assert.equal(verifySshHostFingerprint(fingerprint, Buffer.from("different host key")), false);
  assert.throws(() => normalizeSshHostFingerprint("MD5:aa:bb"), /OpenSSH SHA256/);
  assert.throws(() => normalizeSshHostFingerprint("SHA256:short"), /OpenSSH SHA256/);
});


test("first-use keys survive restarts, reject changes and distinguish ports", async t => {
  const fs = await import("node:fs/promises");
  const dir=await fs.mkdtemp((await import("node:os")).tmpdir()+"/host-key-");
  t.after(()=>fs.rm(dir,{recursive:true,force:true}));
  const key=Buffer.from("one"), other=Buffer.from("two");
  assert.ok(rememberHostKey(dir,"example.test",22,key));
  assert.ok(rememberHostKey(dir,"EXAMPLE.test",22,key));
  assert.equal(rememberHostKey(dir,"example.test",22,other),false);
  assert.ok(rememberHostKey(dir,"example.test",23,other));
  await fs.chmod(dir,0o777);
  assert.equal(rememberHostKey(dir,"example.test",22,key),false);
});
