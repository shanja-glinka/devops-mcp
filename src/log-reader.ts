import type { ToolResult } from "./devops-service.js";
import type { CommandExecutor } from "./types.js";
import { quoteShellArg } from "./utils.js";

export const logReadTool = {
  name: "logs.read",
  description:
    "Read logs on the selected host with Python 3. Default tail reads backwards, head forwards, " +
    "or supply match for a full literal search with bounded samples. Repeat the same file query with " +
    "cursor for another page. The first search counts all matching lines. File search pages retain that size snapshot and stop at overflow " +
    "with matches=null and scan_complete=false, or count remaining matches through EOF. " +
    "Journal and Docker return one snapshot without pagination. Their tails request the last 200 lines " +
    "only (tail_lines), leaving older history unchecked. truncated reports omitted snapshot output. " +
    "Use ops.output for durable job streams.",
  inputSchema: {
    type: "object",
    required: ["source"],
    additionalProperties: false,
    properties: {
      stand: { type: "string" },
      source: { type: "string", enum: ["file", "journal", "docker"] },
      path: { type: "string", description: "Absolute regular file path, required for file." },
      unit: { type: "string", description: "Optional journalctl unit filter." },
      container: { type: "string", description: "Docker container name or ID, required for docker." },
      since: { type: "string", description: "Native journalctl or docker logs --since value." },
      mode: { type: "string", enum: ["head", "tail", "search"] },
      match: { type: "string", description: "Case-sensitive literal within a single line. Required for search." },
      context: { type: "integer", minimum: 0, maximum: 20, description: "Lines before and after each match." },
      cursor: { type: "string", description: "File page token. Use follow_cursor with head to read appended bytes." },
      limit_bytes: { type: "integer", minimum: 4, maximum: 65536, default: 4096 },
      wait_ms: { type: "integer", minimum: 0, maximum: 10000, description: "File head only. Wait for bytes at EOF." },
    },
  },
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
};

function validate(args: Record<string, unknown>, mode: unknown): string | undefined {
  const { source, path, container, match } = args;
  if (source !== "file" && source !== "journal" && source !== "docker") return "Invalid log source.";
  if (mode !== "head" && mode !== "tail" && mode !== "search") return "Invalid log mode.";
  for (const key of Object.keys(args)) {
    if (!Object.hasOwn(logReadTool.inputSchema.properties, key)) return "Invalid log argument.";
  }
  for (const key of ["stand", "path", "container", "unit", "since", "match", "cursor"]) {
    const value = args[key];
    if (value !== undefined && (typeof value !== "string" || !value || /[\0\r\n]/.test(value) || value.length > 4096))
      return `Invalid ${key}.`;
  }
  for (const key of ["limit_bytes", "context", "wait_ms"] as const) {
    const { minimum, maximum } = logReadTool.inputSchema.properties[key];
    const value = args[key];
    if (value !== undefined && (typeof value !== "number" || !Number.isInteger(value) || value < minimum || value > maximum))
      return `Invalid ${key}.`;
  }
  if (source === "file" && (typeof path !== "string" || !path.startsWith("/"))) return "Absolute path required.";
  if (source === "docker" && (typeof container !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(container)))
    return "Invalid Docker container name or ID.";
  if ((source !== "file" && (path !== undefined || args.cursor !== undefined)) ||
      (source === "file" && args.since !== undefined) ||
      (source !== "journal" && args.unit !== undefined) ||
      (source !== "docker" && container !== undefined)) return "Invalid argument for this log source.";
  if (args.wait_ms !== undefined && (source !== "file" || mode !== "head")) return "wait_ms requires file head mode.";
  if (mode === "search" ? !match : match !== undefined || args.context !== undefined)
    return "Search requires match. Only search accepts match and context.";
}

// The shell sees only fixed code. All query fields travel on stdin, and external readers use argv.
// Keep only one page, a small context window and a fixed-size chunk of an arbitrarily long line.
const reader = String.raw`
import base64, collections, hashlib, json, os, stat, subprocess, sys, threading, time

q = json.load(sys.stdin.buffer)
mode, source = q["mode"], q["source"]
limit = q.get("limit_bytes", 4096)
context = q.get("context", 0)
needle = q.get("match", "").encode()

class Stale(Exception):
    pass

def digest(data):
    return hashlib.sha256(data).hexdigest()[:32]

def token(values):
    return base64.urlsafe_b64encode(json.dumps(values).encode()).decode()

def decode_cursor():
    try:
        values = json.loads(base64.urlsafe_b64decode(q["cursor"]))
        identity, offset, size, anchor, after = values
        if not all(type(v) is int for v in (offset, size, after)) or not (0 <= offset <= size and 0 <= after <= context):
            raise Stale()
        return values
    except Exception:
        raise Stale()

def page(raw, backwards=False):
    # A reversible byte view lets us advance by input bytes even for malformed UTF-8.
    if len(raw) <= limit:
        try:
            return raw.decode("utf8"), len(raw)
        except UnicodeDecodeError:
            pass
    chars = raw.decode("utf8", "surrogateescape")
    cost = sum(3 if 0xdc80 <= ord(c) <= 0xdcff else len(c.encode()) for c in chars)
    start, end = 0, len(chars)
    while cost > limit:
        if backwards:
            c = chars[start]
            start += 1
        else:
            end -= 1
            c = chars[end]
        cost -= 3 if 0xdc80 <= ord(c) <= 0xdcff else len(c.encode())
    used = chars[start:end].encode("utf8", "surrogateescape")
    return used.decode("utf8", "replace"), len(used)

def records(stream, offset, end):
    while end is None or offset < end:
        start, sample, overlap, hit = offset, bytearray(), b"", False
        while end is None or offset < end:
            part = stream.readline(65536 if end is None else min(65536, end-offset))
            if not part:
                if end is not None:
                    raise Stale()
                if offset == start:
                    return
                break
            if len(sample) < limit+3:
                sample.extend(part[:limit+3-len(sample)])
            if not hit:
                block = overlap + part
                index = block.find(needle)
                if index >= 0:
                    hit = True
                    if offset - start - len(overlap) + index + len(needle) > limit:
                        sample = bytearray(block[index:index+limit+3])
                elif len(needle) > 1:
                    overlap = block[-(len(needle)-1):]
            offset += len(part)
            if part.endswith(b"\n"):
                break
        yield start, offset, hit, sample

def search(stream, offset=0, end=None, after=0):
    before = collections.deque(maxlen=context)
    matches = clipped = used = 0
    output = []
    resume = None

    def emit(row):
        nonlocal used, resume, clipped, after
        start, stop, hit, sample = row
        if resume is not None:
            return
        if used and stop-start > limit-used:
            resume = (start, after)
            return
        text, consumed = page(sample)
        if used and len(text.encode()) > limit-used:
            resume = (start, after)
            return
        output.append(text)
        used += len(text.encode())
        if consumed < stop-start:
            clipped += 1
            used = limit
        after = context if hit else max(0, after-1)

    for row in records(stream, offset, end):
        if resume is not None:
            matches += int(row[2])
            continue
        if row[2]:
            matches += 1
            while before:
                emit(before.popleft())
            emit(row)
        elif after:
            emit(row)
        else:
            before.append(row)
        # Re-read just the unreturned context on the next page, not the entire suffix.
        if resume is not None and "cursor" in q:
            matches = None
            break
    return dict(output="".join(output), matches=matches, clipped_lines=clipped,
                scan_complete=matches is not None, eof=resume is None), resume

def read_file(f):
    info = os.fstat(f.fileno())
    if not stat.S_ISREG(info.st_mode):
        return dict(error="NOT_REGULAR")
    identity = digest(json.dumps([q.get("stand"), q.get("target"), q["path"], info.st_dev, info.st_ino,
                                  mode, needle.decode(), context]).encode())
    def anchor(size):
        # The buffered scanner may still hold bytes from before a copy-truncate.
        length = min(128, size)
        data = os.pread(f.fileno(), length, size-length)
        if len(data) != length:
            raise Stale()
        return digest(data)

    def verify(size, check):
        current = os.stat(q["path"])
        if not os.path.samestat(info, current) or current.st_size < size or anchor(size) != check:
            raise Stale()
        return current.st_size

    size = info.st_size
    after = 0
    if "cursor" in q:
        key, offset, old_size, old_check, after = decode_cursor()
        if key != identity or size < old_size:
            raise Stale()
    else:
        old_size, old_check = size, anchor(size)
    size = verify(old_size, old_check)
    if "cursor" not in q:
        offset = size if mode == "tail" else 0
    elif mode == "search":
        # Appends belong to a new search, preserving the first page's count.
        size = old_size
    deadline = time.monotonic() + q.get("wait_ms", 0)/1000
    while offset == size and time.monotonic() < deadline:
        time.sleep(min(0.05, max(0, deadline-time.monotonic())))
        size = verify(old_size, old_check)
    check = anchor(size)
    verify(old_size, old_check)
    if mode == "search":
        f.seek(offset)
        result, resume = search(f, offset, size, after)
    else:
        backwards = mode == "tail"
        start = max(0, offset-limit-3) if backwards else offset
        f.seek(start)
        raw = f.read(offset-start if backwards else min(limit+3, size-start))
        text, used = page(raw, backwards)
        pos = offset-used if backwards else offset+used
        done = pos == (0 if backwards else size)
        result = dict(output=text, eof=done, scan_complete=done)
        resume = None if done else (pos, 0)
        if done and not backwards:
            result["follow_cursor"] = token([identity, pos, size, check, 0])
    verify(size, check)
    verify(old_size, old_check)
    if resume:
        result["cursor"] = token([identity, resume[0], size, check, resume[1]])
    return result

def snapshot():
    journal = source == "journal"
    argv = ["journalctl", "--no-pager"] if journal else ["docker", "logs"]
    tail_lines = 200
    if mode == "tail":
        argv.append(("--lines=" if journal else "--tail=") + str(tail_lines))
    if "since" in q:
        argv.append("--since=" + q["since"])
    if journal and "unit" in q:
        argv.append("--unit=" + q["unit"])
    if not journal:
        argv.extend(["--", q["container"]])
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE if journal else subprocess.STDOUT) as proc:
        # Docker container stderr is log content. Journal stderr can report restricted
        # visibility even on exit 0. Drain concurrently without storing diagnostics.
        diagnostic = threading.Event()
        if journal:
            def drain():
                for chunk in iter(lambda: proc.stderr.read(65536), b""):
                    diagnostic.set()
            worker = threading.Thread(target=drain)
            worker.start()
        if mode == "search":
            result, _ = search(proc.stdout)
        else:
            buf, total = b"", 0
            for chunk in iter(lambda: proc.stdout.read(65536), b""):
                total += len(chunk)
                buf = (buf+chunk)[-limit-3:] if mode == "tail" else (buf+chunk)[:limit+3]
            text, used = page(buf, mode == "tail")
            result = dict(output=text, eof=used == total, scan_complete=True)
        code = proc.wait()
        if journal:
            worker.join()
            if diagnostic.is_set():
                return dict(error="JOURNAL_DIAGNOSTIC")
        if code:
            return dict(error="READER_FAILED")
    result["truncated"] = not result["eof"]
    if mode == "tail":
        result.update(tail_lines=tail_lines, scan_complete=False, eof=False)
    return result

try:
    if source == "file":
        with open(q["path"], "rb", opener=lambda path, flags: os.open(path, flags | os.O_NONBLOCK)) as f:
            result = read_file(f)
    else:
        result = snapshot()
except Stale:
    result = dict(error="STALE_CURSOR")
except FileNotFoundError:
    result = dict(error="FILE_MISSING" if source == "file" else "READER_MISSING")
except PermissionError:
    result = dict(error="ACCESS_DENIED")
except OSError:
    result = dict(error="READ_FAILED")
print(json.dumps(result))
`;

const errors: Record<string, string> = {
  STALE_CURSOR: "File changed or cursor does not match this query. Restart without cursor.",
  FILE_MISSING: "Log file does not exist.",
  NOT_REGULAR: "Log path must be a regular file.",
  READER_MISSING: "Required log command is unavailable on the execution host.",
  READER_FAILED: "Log command failed. Check source, permissions and time filter.",
  JOURNAL_DIAGNOSTIC: "journalctl reported a diagnostic. Check journal access and filters before relying on results.",
  ACCESS_DENIED: "Log access denied.",
  READ_FAILED: "Could not read log source.",
};

function failure(error_code: string, summary: string, timed_out = false): ToolResult {
  return { ok: false, changed: false, summary, data: { error_code, timed_out, effects: "none", scan_complete: false } };
}

export async function readLogs(
  ssh: Pick<CommandExecutor, "exec">,
  args: Record<string, unknown>,
  target?: string,
): Promise<ToolResult> {
  const mode = args.mode === undefined ? (args.match === undefined ? "tail" : "search") : args.mode;
  const invalid = validate(args, mode);
  if (invalid) return failure("INVALID_ARGUMENT", invalid);
  try {
    const response = await ssh.exec(`python3 -I -c ${quoteShellArg(reader)}`, {
      stdin: JSON.stringify({ ...args, mode, target }),
      maxOutputChars: 65536 * 6 + 4096,
    });
    if (response.timedOut) return failure("COMMAND_TIMEOUT", "Log scan timed out before completion.", true);
    if (!response.ok) return failure("LOG_EXEC_FAILED", "Log scan failed. Check the connection and Python 3.");
    const data = JSON.parse(response.stdout);
    if (Object.hasOwn(errors, data.error)) return failure(data.error, errors[data.error]);
    if (typeof data.output !== "string" || typeof data.eof !== "boolean" || typeof data.scan_complete !== "boolean")
      return failure("LOG_PROTOCOL_ERROR", "Invalid response from log reader.");
    const warnings: string[] = [];
    if (data.clipped_lines) warnings.push("An oversized line was sampled. Increase limit_bytes for more detail.");
    if (data.tail_lines) warnings.push("Only the native tail window was requested. Older history was not checked.");
    if (data.truncated) warnings.push("Snapshot output truncated. Narrow the query or increase limit_bytes.");
    return { ok: true, changed: false, summary: "Read log page.", warnings, data: { ...data, source: args.source, mode } };
  } catch {
    return failure("LOG_EXEC_FAILED", "No complete log response received. Check the connection.");
  }
}
