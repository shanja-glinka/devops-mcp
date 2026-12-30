import assert from "node:assert/strict";
import test from "node:test";

import { assertNonCatastrophicShellCommand, assertReadOnlyShellCommand } from "../src/command-policy.js";

test("read-only command policy accepts diagnostic commands and pipelines", () => {
  const allowed = [
    "ps aux | head -n 5",
    "date -u '+%Y-%m-%d'",
    "systemctl status nginx --no-pager",
    "systemctl --no-pager --plain status nginx",
    "systemctl --failed --no-pager --plain",
    "systemctl list-units --failed --no-pager",
    "docker compose ps",
    "grep 'error$' /var/log/app.log",
    "journalctl -n 20",
    "find /var/log -maxdepth 2 -type f"
  ];

  for (const command of allowed) {
    assert.doesNotThrow(() => assertReadOnlyShellCommand(command), command);
  }
});

test("read-only command policy rejects mutators, interpreters, redirects, and shell expansion", () => {
  const rejected = [
    "touch /tmp/devops-mcp-policy-test",
    "rm -f /tmp/devops-mcp-policy-test",
    "python3 -c 'print(1)'",
    "cat /etc/hosts > /tmp/hosts-copy",
    "echo $(id)",
    "echo `id`",
    "ps aux || true",
    "ps aux; id",
    "VALUE=1 ps aux",
    "sort *",
    "sort {--out=owned,/etc/hosts}"
  ];

  for (const command of rejected) {
    assert.throws(() => assertReadOnlyShellCommand(command), undefined, command);
  }
});

test("read-only command policy rejects mutation-capable options on otherwise readable tools", () => {
  const rejected = [
    "find /tmp -delete",
    "sysctl -w net.ipv4.ip_forward=1",
    "journalctl --rotate",
    "crontab -r",
    "nginx -s reload",
    "systemctl restart nginx",
    "docker rm container-id",
    "docker compose config --output=/tmp/compose.yml",
    "docker compose config -o=/tmp/compose.yml",
    "npm audit fix",
    "date --set=tomorrow",
    "date -stomorrow",
    "date 0101",
    "date -f '%Y-%m-%d' 2030-01-01",
    "file --compile -m /tmp/magic",
    "file -C -m /tmp/magic",
    "file -Cm /tmp/magic",
    "journalctl --update-catalog",
    "journalctl --update-cat",
    "dmesg -cH",
    "hostname new-hostname",
    "sort --output=/tmp/sorted input.txt",
    "sort --out=/tmp/sorted input.txt",
    "sort -o/tmp/sorted input.txt",
    "ss -K dst 127.0.0.1",
    "ss --kill dst 127.0.0.1",
    "rg --pre 'touch /tmp/pwned' pattern .",
    "rg --hostname-bin=touch pattern .",
    "git diff --output=/tmp/patch",
    "/tmp/ls -la",
    "sysctl -p /tmp/settings.conf",
    "sysctl --system",
    "sysctl -f /etc/sysctl.conf",
    "nginx -q",
    "true | uniq -- - -output",
    "true | uniq - -output",
    "npm audit --fix",
    "pnpm audit --fix"
    ,"npm --cache audit install --package-lock-only --ignore-scripts --offline"
    ,"docker --config ps run alpine"
    ,"systemctl --root status enable foo.service"
    ,"git status --short"
    ,"apt-get -o check-update install bash"
    ,"pm2 --namespace status start /tmp/app.js"
    ,"docker compose --project-name ps up -d"
    ,"service ../../../usr/bin/killall status"
  ];

  for (const command of rejected) {
    assert.throws(() => assertReadOnlyShellCommand(command), undefined, command);
  }
});

test("standard-mode command policy allows normal administration but denies host-wide destruction", () => {
  for (const command of [
    "touch /tmp/reload-required",
    "systemctl restart nginx",
    "rm -rf /tmp/devops-mcp-deploy-cache",
    "docker compose up -d api",
    "apt-get install -y jq"
  ]) {
    assert.doesNotThrow(() => assertNonCatastrophicShellCommand(command), command);
  }
  assert.doesNotThrow(() => assertNonCatastrophicShellCommand('tmpdir=/tmp/build-cache; rm -rf "$tmpdir"'));

  for (const command of [
    "rm -rf /",
    "rm -fr /etc",
    "rm --recursive --force '/var/'",
    "find / -delete",
    "mkfs.ext4 /dev/sda1",
    "dd if=/tmp/image of=/dev/nvme0n1",
    "shutdown -h now",
    "systemctl reboot",
    "iptables -F",
    "nft flush ruleset",
    "docker system prune -a",
    "kill -9 -1",
    "root=/; rm -rf \"$root\"",
    "find / -exec rm -rf {} +"
  ]) {
    assert.throws(() => assertNonCatastrophicShellCommand(command), /catastrophic denylist|blocked/, command);
  }
});

test("catastrophic scan ignores comments but applies to executable runbook content", () => {
  assert.doesNotThrow(() => assertNonCatastrophicShellCommand("echo 'rm -rf /'") );
  assert.doesNotThrow(() => assertNonCatastrophicShellCommand("printf '%s\\n' 'mkfs.ext4 /dev/sda1'") );
  assert.doesNotThrow(() => assertNonCatastrophicShellCommand("#!/usr/bin/env bash\n# reboot is intentionally forbidden\nsystemctl restart nginx\n"));
  assert.throws(
    () => assertNonCatastrophicShellCommand("#!/usr/bin/env bash\n# reviewed\nrm -rf /var\n"),
    /system root/
  );
});
