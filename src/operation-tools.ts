export const COMMAND_PROPERTIES = {
  command: {
    type: "string",
    description: "Shell script; supports pipelines, redirects, substitutions and multiple lines.",
  },
  stand: { type: "string" },
  cwd: { type: "string", description: "Working directory on the execution host." },
  env: { type: "object", additionalProperties: { type: "string" } },
  stdin: { type: "string", description: "Input data supplied separately from the shell script." },
  shell: { type: "string", description: "Shell executable on the execution host; defaults to bash or sh." },
  user: { type: "string", description: "Run as this Unix user via sudo -H -u." },
  sudo: { type: "boolean" },
  timeout_ms: {
    type: "number",
    minimum: 0,
    description: "Command timeout in milliseconds; 0 means no timeout. ops.exec defaults to 0.",
  },
  wait_ms: {
    type: "number",
    minimum: 0,
    description: "How long to await completion before returning an operation ID. ops.exec defaults to 1000ms.",
  },
  background: { type: "boolean", description: "Return the operation ID immediately." },
  operation_id: {
    type: "string",
    description: "Optional idempotency ID. Reusing it reads the original operation instead of executing again.",
  },
  confirm: { type: "boolean", description: "Legacy compatibility field; not required in standard mode." },
};
const transfer = {
  source_path: { type: "string", description: "Exact source file or directory path." },
  destination_path: { type: "string", description: "Exact destination file or directory path." },
  stand: { type: "string" },
  sudo: { type: "boolean", description: "Use configured sudo for target filesystem access." },
  delete: { type: "boolean", description: "Remove destination entries absent from the source. Default false." },
};
const read = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
const write = { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false };
const wait = {
  type: "integer", minimum: 0, maximum: 25000,
  description: "Wait on the execution host for up to this many milliseconds. Defaults to 0. Never stops the job.",
};
export const OPERATION_TOOL_DEFINITIONS = [
  {
    name: "ops.exec",
    description:
      "Execute a full shell command/script through MCP: cwd, env, stdin, user/sudo, no executable allowlist or script length limit. Returns a persistent operation ID and output excerpt; use ops.status/ops.output after reconnecting. Requires python3 on the execution host. No confirm needed in standard mode.",
    inputSchema: {
      type: "object",
      properties: {
        ...COMMAND_PROPERTIES,
        compact: { type: "boolean", description: "Return byte counts without excerpts. Retrieve saved output with ops.output." },
      },
      required: ["command"],
      additionalProperties: false,
    },
    annotations: write,
  },
  {
    name: "ops.cancel",
    description:
      "Ask the original durable job supervisor to stop its own process group. Check ops.status for cancellation or a racing completion. Never takes a PID.",
    inputSchema: {
      type: "object",
      properties: { operation_id: { type: "string" } },
      required: ["operation_id"],
      additionalProperties: false,
    },
    annotations: write,
  },
  {
    name: "ops.cleanup",
    description:
      "Permanently remove saved output and worker files for one completed operation. Keeps its status and ID to prevent replay. Refuses running or uncertain operations.",
    inputSchema: {
      type: "object",
      properties: { operation_id: { type: "string" } },
      required: ["operation_id"],
      additionalProperties: false,
    },
    annotations: { ...write, idempotentHint: true },
  },
  {
    name: "ops.status",
    description:
      "Read an existing command operation by ID, including completion, exit code, timeout and output excerpts. Never re-executes the command. Uses its recorded stand and Unix identity. Use compact and wait_ms to wait for completion without repeating output.",
    inputSchema: {
      type: "object",
      properties: {
        operation_id: { type: "string" },
        compact: { type: "boolean", description: "Report byte counts without stdout or stderr excerpts." },
        wait_ms: wait,
      },
      required: ["operation_id"],
      additionalProperties: false,
    },
    annotations: read,
  },
  {
    name: "ops.output",
    description:
      "Read a byte-offset page of complete saved command stdout or stderr, including while running. Follow next_offset until eof. at_current_end=true with eof=false means output is temporarily drained; use wait_ms to await readable bytes, a match or completion. Output survives MCP reconnection.",
    inputSchema: {
      type: "object",
      properties: {
        operation_id: { type: "string" },
        stream: { type: "string", enum: ["stdout", "stderr"] },
        wait_ms: wait,
        tail: { type: "boolean", description: "Read the last length bytes starting at a UTF-8 boundary. Omit offset and match." },
        match: {
          type: "string", minLength: 1,
          description: "Search from offset on the execution host for the first exact literal and return a page starting there. When match_found is false retry from next_offset, which retains overlap until completion.",
        },
        offset: { type: "number", minimum: 0 },
        length: { type: "number", minimum: 4, maximum: 1000000 },
      },
      required: ["operation_id"],
      additionalProperties: false,
    },
    annotations: read,
  },
  {
    name: "files.upload",
    description:
      "Upload a binary file or directory from the MCP server machine to a stand via the existing connection. source_path is on the MCP server, not on a remote client's machine. Transfers bytes natively, preserves modes/symlinks and verifies SHA-256; no base64 in model context.",
    inputSchema: {
      type: "object",
      properties: transfer,
      required: ["source_path", "destination_path"],
      additionalProperties: false,
    },
    annotations: write,
  },
  {
    name: "files.download",
    description:
      "Download a file/directory from a stand to the MCP server machine via the existing connection. Preserves modes/symlinks and verifies SHA-256. destination_path is on the MCP server machine.",
    inputSchema: {
      type: "object",
      properties: transfer,
      required: ["source_path", "destination_path"],
      additionalProperties: false,
    },
    annotations: write,
  },
  {
    name: "files.sync",
    description:
      "Synchronize a directory/file in either direction using SHA-256 to skip unchanged files. Default direction upload; delete=false preserves extra destination entries. Local paths refer to the MCP server machine.",
    inputSchema: {
      type: "object",
      properties: { ...transfer, direction: { type: "string", enum: ["upload", "download"] } },
      required: ["source_path", "destination_path"],
      additionalProperties: false,
    },
    annotations: write,
  },
  ...["files.stat", "files.hash"].map((name) => ({
    name,
    description:
      "Read path metadata and SHA-256 for a regular file on the selected stand (including symlink target or directory metadata).",
    inputSchema: {
      type: "object",
      properties: { path: { type: "string" }, stand: { type: "string" }, sudo: { type: "boolean" } },
      required: ["path"],
      additionalProperties: false,
    },
    annotations: read,
  })),
];
