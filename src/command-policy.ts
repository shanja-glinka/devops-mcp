const SIMPLE_READ_ONLY_COMMANDS = new Set([
  "cat",
  "cut",
  "date",
  "df",
  "du",
  "file",
  "free",
  "grep",
  "head",
  "hostname",
  "id",
  "lsof",
  "ls",
  "netstat",
  "pgrep",
  "ps",
  "pwd",
  "readlink",
  "realpath",
  "sort",
  "ss",
  "stat",
  "tail",
  "tr",
  "true",
  "uname",
  "uniq",
  "uptime",
  "vm_stat",
  "wc",
  "who",
  "whoami",
]);

const PM2_READ_ONLY = new Set(["describe", "jlist", "list", "logs", "ls", "prettylist", "show", "status"]);
const SYSTEMCTL_READ_ONLY = new Set([
  "cat",
  "is-active",
  "is-enabled",
  "is-failed",
  "list-dependencies",
  "list-sockets",
  "list-timers",
  "list-unit-files",
  "list-units",
  "show",
  "status",
]);
const DOCKER_READ_ONLY = new Set([
  "diff",
  "events",
  "images",
  "info",
  "inspect",
  "logs",
  "port",
  "ps",
  "stats",
  "top",
  "version",
]);
const DOCKER_OBJECT_READ_ONLY = new Set(["inspect", "list", "ls"]);
const DOCKER_COMPOSE_READ_ONLY = new Set(["config", "images", "list", "logs", "ls", "ps", "top", "version"]);

type CatastrophicRule = { pattern: RegExp; reason: string };

const SYSTEM_ROOT_TARGET = String.raw`["']?(?:\/|\/\*|\/(?:bin|boot|dev|etc|home|lib|lib64|opt|proc|root|run|sbin|srv|sys|usr|var)(?:\/\*)?\/?)["']?`;

const CATASTROPHIC_COMMAND_RULES: readonly CatastrophicRule[] = [
  {
    pattern: new RegExp(
      String.raw`\brm\b(?=[^;&|\n]*(?:--recursive|-[A-Za-z]*[rR]))(?=[^;&|\n]*(?:--force|-[A-Za-z]*f))[^;&|\n]*\s${SYSTEM_ROOT_TARGET}(?=\s|$|[;&|])`,
      "i",
    ),
    reason: "recursive forced deletion of a system root is blocked",
  },
  {
    pattern: new RegExp(String.raw`\bfind\s+${SYSTEM_ROOT_TARGET}(?=\s)[^;&|\n]*\s-delete\b`, "i"),
    reason: "recursive deletion from a system root is blocked",
  },
  {
    pattern: new RegExp(
      String.raw`\bfind\s+${SYSTEM_ROOT_TARGET}(?=\s)[^;&|\n]*\s-(?:exec|execdir|ok|okdir)\s+(?:sudo\s+)?rm\b(?=[^;&|\n]*(?:--recursive|-[A-Za-z]*[rR]))(?=[^;&|\n]*(?:--force|-[A-Za-z]*f))`,
      "i",
    ),
    reason: "indirect recursive deletion from a system root is blocked",
  },
  {
    pattern: /\b(?:mkfs(?:\.[a-z0-9]+)?|mke2fs|wipefs)\b/i,
    reason: "filesystem formatting/signature erasure is blocked",
  },
  {
    pattern: /\bdd\b[^;&|\n]*\bof=["']?\/dev\/(?:sd|vd|xvd|nvme|mmcblk|disk\/)[a-z0-9/_-]*/i,
    reason: "raw writes to block devices are blocked",
  },
  {
    pattern: /(?:>|tee\s+(?:--\s+)?)\s*["']?\/dev\/(?:sd|vd|xvd|nvme|mmcblk|disk\/)[a-z0-9/_-]*/i,
    reason: "direct writes to block devices are blocked",
  },
  {
    pattern: /\b(?:shred|blkdiscard)\b[^;&|\n]*\/dev\/(?:sd|vd|xvd|nvme|mmcblk|disk\/)[a-z0-9/_-]*/i,
    reason: "destructive block-device erasure is blocked",
  },
  {
    pattern:
      /(?:^|[;&|(\n]\s*)(?:sudo\s+)?(?:(?:\/usr)?\/sbin\/)?(?:shutdown|poweroff|halt|reboot)\b|\bsystemctl\s+(?:--[A-Za-z0-9_-]+\s+)*(?:reboot|poweroff|halt)\b|\b(?:init|telinit)\s+[06]\b/i,
    reason: "host shutdown/reboot is blocked",
  },
  {
    pattern: /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}/,
    reason: "fork-bomb patterns are blocked",
  },
  {
    pattern: /\b(?:iptables|ip6tables)\b[^;&|\n]*\s-F(?:\s|$)|\bnft\s+flush\s+ruleset\b/i,
    reason: "global firewall flush is blocked",
  },
  {
    pattern: /\bufw\s+(?:--force\s+)?reset\b/i,
    reason: "global firewall reset is blocked",
  },
  {
    pattern: /\b(?:pvremove|vgremove|lvremove|zpool\s+destroy)\b/i,
    reason: "storage-pool destruction is blocked",
  },
  {
    pattern: /\bdocker\s+(?:system\s+prune\b[^\n;&|]*\s-a(?:\s|$)|volume\s+prune\b)/i,
    reason: "global Docker data pruning is blocked",
  },
  {
    pattern: /\bkill\s+(?:-[A-Za-z]*9[A-Za-z]*\s+)?-1(?:\s|$)/i,
    reason: "signaling every permitted process is blocked",
  },
];

export const CATASTROPHIC_DENYLIST_DESCRIPTIONS: readonly string[] = CATASTROPHIC_COMMAND_RULES.map(
  (rule) => rule.reason,
);

function splitShellCommandSegments(script: string): string[] {
  const segments: string[] = [];
  let current = "";
  let quote: "'" | '"' | null = null;
  let escaped = false;
  for (const character of script) {
    if (escaped) {
      current += character;
      escaped = false;
      continue;
    }
    if (character === "\\" && quote !== "'") {
      current += character;
      escaped = true;
      continue;
    }
    if (quote) {
      current += character;
      if (character === quote) {
        quote = null;
      }
      continue;
    }
    if (character === "'" || character === '"') {
      quote = character;
      current += character;
      continue;
    }
    if (character === ";" || character === "|" || character === "&" || character === "\n") {
      if (current.trim()) {
        segments.push(current.trim());
      }
      current = "";
      continue;
    }
    current += character;
  }
  if (current.trim()) {
    segments.push(current.trim());
  }
  return segments;
}

function catastrophicScanText(script: string): string {
  return splitShellCommandSegments(script)
    .filter((segment) => {
      const tokens = tokenize(segment);
      let index = 0;
      while (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[index] ?? "")) {
        index += 1;
      }
      if (tokens[index] === "sudo") {
        index += 1;
        while ((tokens[index] ?? "").startsWith("-")) {
          index += 1;
        }
      }
      const executable = tokens[index] ?? "";
      // Literal examples in diagnostics should not trip the denylist. Command
      // substitutions remain scanned because they execute despite echo/printf.
      return !(["echo", "printf"].includes(executable) && !segment.includes("$(") && !segment.includes("`"));
    })
    .join("\n");
}

function isSystemRootPath(value: string): boolean {
  const normalized = value.replace(/\/+$/, "") || "/";
  return new Set([
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib64",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/usr",
    "/var",
  ]).has(normalized);
}

function assertNoResolvedVariableRootDelete(script: string): void {
  const assignments = new Map<string, string>();
  for (const segment of splitShellCommandSegments(script)) {
    const tokens = tokenize(segment);
    let index = 0;
    while (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[index] ?? "")) {
      const assignment = tokens[index]!;
      const equals = assignment.indexOf("=");
      assignments.set(assignment.slice(0, equals), assignment.slice(equals + 1));
      index += 1;
    }
    if (index >= tokens.length) {
      continue;
    }
    if (tokens[index] === "sudo") {
      index += 1;
      while ((tokens[index] ?? "").startsWith("-")) {
        index += 1;
      }
    }
    if (tokens[index] !== "rm") {
      continue;
    }
    const args = tokens.slice(index + 1);
    const recursive = args.some((arg) => arg === "--recursive" || /^-[^-]*[rR]/.test(arg));
    const forced = args.some((arg) => arg === "--force" || /^-[^-]*f/.test(arg));
    if (!recursive || !forced) {
      continue;
    }
    for (const arg of args) {
      const match = arg.match(/^\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))$/);
      const name = match?.[1] || match?.[2];
      if (name && isSystemRootPath(assignments.get(name) ?? "")) {
        throw new Error(
          "Command rejected: recursive forced deletion resolves a variable to a system root. This catastrophic denylist cannot be disabled in-session.",
        );
      }
    }
  }
}

/**
 * Standard mode permits normal administration, including arbitrary confirmed
 * shell, but keeps a small non-overridable denylist for host-wide destruction.
 */
export function assertNonCatastrophicShellCommand(commandOrScript: string): void {
  if (/[\0]/.test(commandOrScript)) {
    throw new Error("Command rejected: NUL bytes are not allowed.");
  }
  const executableText = commandOrScript
    .split(/\r?\n/)
    .filter((line) => !/^\s*#/.test(line))
    .join("\n")
    .replace(/\\\n/g, " ");
  assertNoResolvedVariableRootDelete(executableText);
  const scanText = catastrophicScanText(executableText);
  for (const rule of CATASTROPHIC_COMMAND_RULES) {
    if (rule.pattern.test(scanText)) {
      throw new Error(
        `Command rejected: ${rule.reason}. This catastrophic denylist cannot be disabled in-session.`,
      );
    }
  }
}

function assertSafeShellSyntax(command: string): void {
  if (/[\r\n\0]/.test(command)) {
    throw new Error("ops.run accepts one command line only.");
  }

  let quote: "'" | '"' | null = null;
  let escaped = false;
  for (const character of command) {
    if (escaped) {
      escaped = false;
      continue;
    }
    if (character === "\\" && quote !== "'") {
      escaped = true;
      continue;
    }
    if (quote === "'") {
      if (character === "'") {
        quote = null;
      }
      continue;
    }
    if (quote === '"') {
      if (character === '"') {
        quote = null;
      } else if (character === "$" || character === "`") {
        throw new Error("Shell expansion and command substitution are not allowed in ops.run.");
      }
      continue;
    }
    if (character === "'" || character === '"') {
      quote = character;
      continue;
    }
    if (";&<>`$".includes(character)) {
      throw new Error(
        "ops.run allows read-only pipelines only; shell control, redirects, expansion, and substitution are blocked.",
      );
    }
    if ("*?[]{}()".includes(character)) {
      throw new Error("Unquoted glob, brace, and grouping expansion are not allowed in ops.run.");
    }
  }
}

function splitPipeline(command: string): string[] {
  const segments: string[] = [];
  let current = "";
  let quote: "'" | '"' | null = null;
  let escaped = false;

  for (const character of command) {
    if (escaped) {
      current += character;
      escaped = false;
      continue;
    }
    if (character === "\\" && quote !== "'") {
      current += character;
      escaped = true;
      continue;
    }
    if (quote) {
      current += character;
      if (character === quote) {
        quote = null;
      }
      continue;
    }
    if (character === "'" || character === '"') {
      quote = character;
      current += character;
      continue;
    }
    if (character === "|") {
      if (!current.trim()) {
        throw new Error("Empty pipeline segment is not allowed in ops.run.");
      }
      segments.push(current.trim());
      current = "";
      continue;
    }
    current += character;
  }

  if (quote || escaped) {
    throw new Error("Unterminated quote or escape in ops.run command.");
  }
  if (!current.trim()) {
    throw new Error("Empty pipeline segment is not allowed in ops.run.");
  }
  segments.push(current.trim());
  return segments;
}

function tokenize(segment: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let quote: "'" | '"' | null = null;
  let escaped = false;

  const flush = (): void => {
    if (current) {
      tokens.push(current);
      current = "";
    }
  };

  for (const character of segment) {
    if (escaped) {
      current += character;
      escaped = false;
      continue;
    }
    if (character === "\\" && quote !== "'") {
      escaped = true;
      continue;
    }
    if (quote) {
      if (character === quote) {
        quote = null;
      } else {
        current += character;
      }
      continue;
    }
    if (character === "'" || character === '"') {
      quote = character;
      continue;
    }
    if (/\s/.test(character)) {
      flush();
      continue;
    }
    current += character;
  }
  if (quote || escaped) {
    throw new Error("Unterminated quote or escape in ops.run command.");
  }
  flush();
  return tokens;
}

function rejectOptions(args: readonly string[], patterns: readonly RegExp[], command: string): void {
  for (const arg of args) {
    if (patterns.some((pattern) => pattern.test(arg))) {
      throw new Error(`Option ${JSON.stringify(arg)} is not read-only for ${command}.`);
    }
  }
}

function rejectShortOptionCharacters(args: readonly string[], characters: string, command: string): void {
  for (const arg of args) {
    if (!/^-[^-]/.test(arg)) {
      continue;
    }
    const body = arg.slice(1);
    if ([...characters].some((character) => body.includes(character))) {
      throw new Error(`Option ${JSON.stringify(arg)} is not read-only for ${command}.`);
    }
  }
}

function rejectAbbreviatedLongOptions(
  args: readonly string[],
  dangerousOptions: readonly string[],
  command: string,
): void {
  for (const arg of args) {
    if (!arg.startsWith("--") || arg === "--") {
      continue;
    }
    const name = arg.slice(2).split("=", 1)[0];
    if (name && dangerousOptions.some((dangerous) => dangerous.startsWith(name))) {
      throw new Error(`Option ${JSON.stringify(arg)} is not read-only for ${command}.`);
    }
  }
}

function assertAllowedSegment(segment: string): void {
  const tokens = tokenize(segment);
  if (tokens.length === 0) {
    throw new Error("Empty command is not allowed in ops.run.");
  }
  if (tokens[0].includes("/") || tokens[0].includes("\\")) {
    throw new Error("ops.run executables must use allowlisted command names without a filesystem path.");
  }
  const executable = tokens[0];
  const args = tokens.slice(1);

  if (SIMPLE_READ_ONLY_COMMANDS.has(executable)) {
    if (executable === "date") {
      const displayOnlyFlags = new Set([
        "-u",
        "-R",
        "--utc",
        "--universal",
        "--rfc-email",
        "--resolution",
        "--help",
        "--version",
      ]);
      const unsafe = args.find(
        (arg) =>
          !arg.startsWith("+") &&
          !displayOnlyFlags.has(arg) &&
          !/^-I(?:(?:date|hours|minutes|seconds|ns)|[dhmns])?$/.test(arg) &&
          !/^--iso-8601(?:=(?:date|hours|minutes|seconds|ns))?$/.test(arg) &&
          !/^--rfc-3339=(?:date|seconds|ns)$/.test(arg),
      );
      if (unsafe) {
        throw new Error(`date argument ${JSON.stringify(unsafe)} is not in the display-only allowlist.`);
      }
    }
    if (executable === "du") {
      rejectOptions(args, [/^--files0-from(?:=|$)/], executable);
    }
    if (executable === "file") {
      rejectOptions(args, [/^-C$/, /^--compile$/], executable);
      rejectShortOptionCharacters(args, "C", executable);
      rejectAbbreviatedLongOptions(args, ["compile"], executable);
    }
    if (executable === "hostname") {
      const readFlags = new Set([
        "-a",
        "-A",
        "-d",
        "-f",
        "-i",
        "-I",
        "-s",
        "-y",
        "--alias",
        "--all-fqdns",
        "--domain",
        "--fqdn",
        "--ip-address",
        "--all-ip-addresses",
        "--short",
        "--yp",
      ]);
      if (args.some((arg) => !readFlags.has(arg))) {
        throw new Error("hostname arguments that can change host identity are not allowed in ops.run.");
      }
    }
    if (executable === "sort") {
      rejectOptions(args, [/^-o(?:.*)$/, /^--output(?:=|$)/, /^--compress-program(?:=|$)/], executable);
      rejectShortOptionCharacters(args, "o", executable);
      rejectAbbreviatedLongOptions(args, ["output", "compress-program"], executable);
    }
    if (executable === "ss") {
      rejectShortOptionCharacters(args, "K", executable);
      rejectAbbreviatedLongOptions(args, ["kill"], executable);
    }
    if (executable === "tail") {
      rejectOptions(args, [/^--pid(?:=|$)/], executable);
    }
    if (executable === "uniq") {
      const longFlags = new Set(["--count", "--repeated", "--unique", "--ignore-case", "--zero-terminated"]);
      if (args.some((arg) => !/^-[cduiD]+$/.test(arg) && !longFlags.has(arg))) {
        throw new Error(
          "uniq accepts only valueless read-only flags in ops.run; pipe input instead of using file operands.",
        );
      }
    }
    return;
  }

  // Fixed JSON health reads only. Other smartctl/nvme subcommands can mutate
  // controller state, run self-tests or erase devices and remain denied.
  if (executable === "smartctl") {
    if (
      args.length !== 3 ||
      args[0] !== "-a" ||
      args[1] !== "-j" ||
      !/^\/dev\/(?:sd[a-z]{1,3}|hd[a-z]{1,3}|nvme\d{1,3}(?:n\d{1,3})?)$/.test(args[2])
    ) {
      throw new Error("Only smartctl -a -j with an explicit supported device is allowed in ops.run.");
    }
    return;
  }
  if (executable === "nvme") {
    if (
      args.length !== 4 ||
      args[0] !== "smart-log" ||
      args[1] !== "-o" ||
      args[2] !== "json" ||
      !/^\/dev\/nvme\d{1,3}(?:n\d{1,3})?$/.test(args[3])
    ) {
      throw new Error("Only nvme smart-log -o json with an explicit NVMe device is allowed in ops.run.");
    }
    return;
  }
  if (executable === "find") {
    rejectOptions(
      args,
      [/^-delete$/, /^-(?:exec|execdir|ok|okdir)$/, /^-(?:fprint|fprintf|fls)(?:0)?$/],
      executable,
    );
    return;
  }
  if (executable === "journalctl") {
    rejectOptions(
      args,
      [/^--(?:rotate|flush|sync|relinquish-var|smart-relinquish-var|setup-keys|update-catalog)$/, /^--vacuum-/],
      executable,
    );
    rejectAbbreviatedLongOptions(
      args,
      [
        "rotate",
        "flush",
        "sync",
        "relinquish-var",
        "smart-relinquish-var",
        "setup-keys",
        "update-catalog",
        "vacuum-size",
        "vacuum-time",
        "vacuum-files",
      ],
      executable,
    );
    return;
  }
  if (executable === "dmesg") {
    rejectOptions(
      args,
      [/^-(?:c|C|D|E|n)$/, /^--(?:clear|read-clear|console-off|console-on|console-level)(?:=|$)/],
      executable,
    );
    rejectShortOptionCharacters(args, "cCDEn", executable);
    rejectAbbreviatedLongOptions(
      args,
      ["clear", "read-clear", "console-off", "console-on", "console-level"],
      executable,
    );
    return;
  }
  if (executable === "sysctl") {
    rejectOptions(args, [/^-w$/, /^--write$/, /^-p(?:.*)$/, /^--load(?:=|$)/, /^--system$/], executable);
    rejectShortOptionCharacters(args, "wpf", executable);
    rejectAbbreviatedLongOptions(args, ["write", "load", "system"], executable);
    if (args.some((arg) => arg.includes("="))) {
      throw new Error("sysctl assignments are not allowed in ops.run.");
    }
    return;
  }
  if (executable === "crontab") {
    if (args.length !== 1 || args[0] !== "-l") {
      throw new Error("Only crontab -l is allowed in ops.run.");
    }
    return;
  }
  if (executable === "nginx") {
    if (
      args.length === 0 ||
      args.some((arg) => !["-t", "-T", "-v", "-V", "-q"].includes(arg)) ||
      !args.some((arg) => ["-t", "-T", "-v", "-V"].includes(arg))
    ) {
      throw new Error("Only nginx test/version flags are allowed in ops.run.");
    }
    return;
  }
  if (executable === "systemctl") {
    const displayFlags = new Set(["--no-pager", "--plain", "--full"]);
    if (args.includes("--failed")) {
      if (args.every((arg) => arg === "--failed" || displayFlags.has(arg))) {
        return;
      }
      const semantic = args.filter((arg) => !displayFlags.has(arg));
      if (semantic[0] === "list-units" && semantic.slice(1).every((arg) => arg === "--failed")) {
        return;
      }
      throw new Error("systemctl --failed cannot be combined with an action in ops.run.");
    }
    let actionIndex = 0;
    while (displayFlags.has(args[actionIndex] ?? "")) {
      actionIndex += 1;
    }
    const action = args[actionIndex] ?? "";
    if (!action) {
      return;
    }
    if (!SYSTEMCTL_READ_ONLY.has(action)) {
      throw new Error(`systemctl action ${JSON.stringify(action)} is not allowed in ops.run.`);
    }
    return;
  }
  if (executable === "service") {
    const serviceName = args[0] ?? "";
    if (
      args.length !== 2 ||
      !/^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$/.test(serviceName) ||
      serviceName.includes("..") ||
      args[1] !== "status"
    ) {
      throw new Error("Only service <name> status is allowed in ops.run.");
    }
    return;
  }
  if (executable === "pm2") {
    const action = args[0] ?? "";
    if (!PM2_READ_ONLY.has(action)) {
      throw new Error(`pm2 action ${JSON.stringify(action)} is not allowed in ops.run.`);
    }
    return;
  }
  if (executable === "docker") {
    const action = args[0] ?? "";
    const remaining = args.slice(1);
    if (DOCKER_READ_ONLY.has(action)) {
      return;
    }
    if (["network", "volume"].includes(action) && DOCKER_OBJECT_READ_ONLY.has(remaining[0] ?? "")) {
      return;
    }
    if (action === "compose" && DOCKER_COMPOSE_READ_ONLY.has(remaining[0] ?? "")) {
      rejectOptions(remaining, [/^-o(?:.*)$/, /^--output(?:=|$)/], "docker compose");
      rejectShortOptionCharacters(remaining, "o", "docker compose");
      rejectAbbreviatedLongOptions(remaining, ["output"], "docker compose");
      return;
    }
    throw new Error(`docker action ${JSON.stringify(action)} is not allowed in ops.run.`);
  }
  throw new Error(`Executable ${JSON.stringify(executable)} is not in the ops.run read-only allowlist.`);
}

/**
 * Validate the conservative shell subset accepted by the read-only escape hatch.
 * Arbitrary shell remains available only through confirmed ops.apply/runbooks.
 */
export function assertReadOnlyShellCommand(command: string): void {
  const normalized = command.trim();
  if (!normalized) {
    throw new Error("Command must not be empty.");
  }
  if (normalized.length > 4_000) {
    throw new Error("Command is too long for ops.run; create a reviewed runbook instead.");
  }
  assertSafeShellSyntax(normalized);
  if (/^\s*[A-Za-z_][A-Za-z0-9_]*\s*=/.test(normalized)) {
    throw new Error("Environment assignments are not allowed in ops.run.");
  }

  for (const segment of splitPipeline(normalized)) {
    assertAllowedSegment(segment);
  }
}
