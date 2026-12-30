import assert from "node:assert/strict";
import test from "node:test";
import type { AppConfig } from "../src/config.js";
import { DevopsService } from "../src/devops-service.js";
import { filesystemUsage, ROOT_DISK_COMMAND, rootDiskUsage } from "../src/filesystem-usage.js";
import type { CommandExecutor } from "../src/types.js";

const header = "Filesystem Size Used Avail Use% Mounted on\n";

function serviceFor(output: string, diskOk = true) {
  const executor = {
    async exec(command: string) {
      const disk = command === ROOT_DISK_COMMAND;
      const ok = !disk || diskOk;
      const stdout = disk ? output : command.includes("is-active nginx") ? "active" : "";
      return { command, stdout, stderr: "", ok, code: ok ? 0 : 1, durationMs: 1, timedOut: false };
    }
  };
  const manager = {
    withSsh: (_stand: unknown, run: (ssh: CommandExecutor) => Promise<unknown>) => run(executor as CommandExecutor)
  };
  return new DevopsService(
    { rootDir: process.cwd(), localConfig: { stands: { demo: { execution: "local" } } } } as AppConfig,
    { path: () => "fixture.md", async readGlobalKeyValues() { return {}; } } as never,
    manager as never
  );
}

test("stand.snapshot checks only root Use%, including both thresholds", async () => {
  for (const [percent, level] of [[9, null], [72, null], [89, null], [90, "warn"], [99, "warn"], [100, "crit"]] as const) {
    const root = `/dev/ploop24825p1   99G   67G   28G  ${percent}% /`;
    const service = serviceFor(header + "other 90G 90G 0 100% /var\n" + root + "\n");
    const result = await service.standSnapshot({ stand: "demo" });
    const { resources, alerts } = result.data as { resources: { diskRoot: string }; alerts: Array<{ reason: string; level: string }> };
    assert.equal(resources.diskRoot, root);
    const diskAlerts = alerts.filter(alert => alert.reason.includes("disk usage"));
    assert.deepEqual(diskAlerts.map(alert => alert.level), level ? [level] : []);
    if (level) assert.match(diskAlerts[0].reason, new RegExp(String(percent) + "%"));
  }
});

test("root parsing tolerates spaces and rejects missing, unrelated and malformed readings", () => {
  assert.equal(rootDiskUsage("my device 9.9G 9G 912M 91% /\r\n")?.usedPercent, 91);
  assert.equal(rootDiskUsage("/dev/x 9G 9G -1M 101% /")?.usedPercent, 101);
  for (const line of ["", "cpu usage 100% /", "disk 9G 9G 0 ? /", "disk 99G 80G 9G 90% /var", "disk 1G 1G 0 100% / path"]) {
    assert.equal(rootDiskUsage(header + line), undefined);
  }
  assert.equal(filesystemUsage("/dev/x ext4 1G 1G 0 100% /some mount")[0].mount, "/some mount");
});

test("incident.check ignores unrelated full mounts, percentage strings and failed probes", async () => {
  const full = "/dev/x 10G 10G 0 100% /";
  for (const [line, ok, expected] of [[full, true, true], [full, false, false], [full + "var", true, false],
    ["/dev/100% 99G 67G 28G 72% /", true, false]] as const) {
    const service = serviceFor(header + line, ok);
    const result = await service.incidentCheck({ stand: "demo", target: "test-service" });
    assert.equal((result.data as { probable_cause: string }).probable_cause.includes("Disk appears full"), expected);
  }
});

test("diagnostics distinguish df rows and space errors from progress or CPU percentages", () => {
  const diagnostic = serviceFor("") as unknown as {
    analyzeSavedBundle(bundle: unknown): { findings: Array<{ title: string }> };
  };
  for (const [stdout, expected] of [["CPU 100% busy\ndownload 100% complete", false],
    ["/dev/a ext4 950G 950G 0 100% /var", true], ["No space left on device", true]] as const) {
    const analysis = diagnostic.analyzeSavedBundle({ kind: "runtime", sections: [{ name: "test", stdout, stderr: "" }] });
    assert.equal(analysis.findings.some(f => f.title.includes("Disk full")), expected);
  }
});
