import test from "node:test";
import assert from "node:assert/strict";
import { assertReadOnlyShellCommand } from "../src/command-policy.js";

test("storage telemetry permits only fixed health reads", () => {
  for (const command of ["smartctl -a -j '/dev/sda'", "smartctl -a -j /dev/nvme0n1", "nvme smart-log -o json '/dev/nvme0n1'"]) {
    assert.doesNotThrow(() => assertReadOnlyShellCommand(command));
  }
  for (const command of [
    "smartctl -a -j /dev/sda -s off", "smartctl -t long /dev/sda", "smartctl --set=wcache,off /dev/sda",
    "smartctl -a -j /dev/sda --set=security-freeze", "smartctl -a -j /tmp/device", "smartctl -a -j /dev/../etc/passwd",
    "nvme format /dev/nvme0n1", "nvme sanitize /dev/nvme0", "nvme smart-log -o json /dev/sda",
    "nvme smart-log -o json /dev/nvme0 --raw-binary", "nvme smart-log -o json /dev/nvme0n1 > /tmp/log"
  ]) assert.throws(() => assertReadOnlyShellCommand(command));
});
