import path from "node:path";
import { quoteShellArg } from "./utils.js";

/** Operator-configured references only; password bytes never cross the transport. */
export interface ServerReadAuth {
  files: string[];
  key: string;
  sudo?: boolean;
}

export function parseServerReadAuth(value: unknown, auth: string): ServerReadAuth | undefined {
  if (value === undefined) return undefined;
  if (auth) throw new Error("Configure either auth or serverReadAuth, not both.");
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid serverReadAuth.");
  const source = value as Record<string, unknown>;
  if (
    Object.keys(source).some((key) => !["files", "key", "sudo"].includes(key)) ||
    !Array.isArray(source.files) ||
    source.files.length < 1 ||
    source.files.length > 4 ||
    !source.files.every(
      (file) =>
        typeof file === "string" &&
        path.posix.isAbsolute(file) &&
        file.length <= 4096 &&
        !/[\r\n\0]/.test(file) &&
        path.posix.normalize(file) === file,
    ) ||
    typeof source.key !== "string" ||
    !/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(source.key) ||
    (source.sudo !== undefined && typeof source.sudo !== "boolean")
  ) {
    throw new Error("Invalid serverReadAuth files/key/sudo.");
  }
  return {
    files: [...source.files] as string[],
    key: source.key,
    ...(source.sudo === undefined ? {} : { sudo: source.sudo }),
  };
}

// Literal dotenv assignments only: no shell sourcing, interpolation or commands.
// stdout remains reserved for the database client; loader failures are generic.
const LOADER = String.raw`import base64, json, os, re, stat, subprocess, sys
try:
    spec = json.loads(base64.b64decode(sys.argv[1]))
    value = None
    for filename in spec["files"]:
        if os.path.realpath(filename) != filename:
            raise ValueError()
        before = os.lstat(filename)
        if not stat.S_ISREG(before.st_mode) or before.st_size > 1048576:
            raise ValueError()
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            current = os.fstat(stream.fileno())
            if (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino):
                raise ValueError()
            text = stream.read(1048577)
        if len(text) > 1048576:
            raise ValueError()
        for line in text.splitlines():
            match = re.match(r"^\s*(?:export\s+)?" + re.escape(spec["key"]) + r"\s*=\s*(.*)$", line)
            if not match:
                continue
            raw = match.group(1).strip()
            if raw.startswith("'"):
                quoted = re.fullmatch(r"'([^']*)'\s*(?:#.*)?", raw)
                if not quoted:
                    raise ValueError()
                value = quoted.group(1)
            elif raw.startswith('"'):
                quoted = re.fullmatch(r'"((?:\\.|[^"\\])*)"\s*(?:#.*)?', raw)
                if not quoted:
                    raise ValueError()
                value = quoted.group(1).replace(r"\n", "\n").replace(r"\r", "\r")
            else:
                value = raw.split("#", 1)[0].strip()
    if not value or any(char in value for char in "\r\n\0"):
        raise ValueError()
    environment = dict(os.environ)
    environment[spec["target"]] = value
    if "stdin" in spec:
        result = subprocess.run(["/bin/sh", "-c", spec["command"]], input=spec["stdin"].encode(), env=environment)
        sys.exit(result.returncode if result.returncode >= 0 else 1)
    os.execve("/bin/sh", ["sh", "-c", spec["command"]], environment)
except Exception:
    sys.stderr.write("Configured server-side read authentication unavailable.\n")
    sys.exit(65)
`;

/** SQL is caller-provided tool input; host password values are never in the payload. */
export function withServerReadAuth(
  source: ServerReadAuth,
  target: "PGPASSWORD" | "REDISCLI_AUTH",
  command: string,
  stdin?: string,
): string {
  const payload = Buffer.from(
    JSON.stringify({
      files: source.files,
      key: source.key,
      target,
      command,
      ...(stdin === undefined ? {} : { stdin }),
    }),
  ).toString("base64");
  return "python3 -c " + quoteShellArg(LOADER) + " " + quoteShellArg(payload);
}
