# How much log text reaches the agent?

A command can succeed while the useful line falls outside the preview. This benchmark uses a real MCP client and a local execution profile to test what each response contains. No SSH account, API key, model or private log is needed.

## Reproduce the result

From a clean checkout with Node.js 22.16+ or 24, npm, Bash and Python 3, run

```sh
npm ci
npm run build
npm run benchmark:logs -- --verify
```

This checks [the recorded result](logs.json) field by field, excluding the optional token counts. CI runs the same check. GitHub Releases include this record as `log-benchmark.json` with its checksum in `SHA256SUMS`. To check token counts too, use a Python environment with tiktoken 0.14.0 on PATH. With uv installed, run

```sh
uv run --isolated --no-project --with tiktoken==0.14.0 node scripts/benchmark-logs.mjs --tokens --verify
```

The optional tokenizer may download its vocabulary on first use. Neither uv nor tiktoken ships in the server. The [driver](../scripts/benchmark-logs.mjs) creates an isolated workspace, writes the fixture, calls the built MCP over stdio and removes the workspace. Its public result contains only fixed labels, measurements, synthetic line numbers and a fixture digest. Keep local debug logs private.

## What was measured

The generator creates 18,000 fixed-width ASCII lines. Each has a five-digit ID, a status, a forty-digit counter and a newline. Lines 2, 9,000 and 17,999 carry FAIL. The file is 936,000 bytes. Its SHA-256 digest pins the input. The first row is a reference count. Each other row measures one tool call after setup.

| Returned text | UTF-8 bytes | o200k_base tokens | Visible FAIL lines |
| --- | ---: | ---: | --- |
| Entire fixture, counted offline | 936,000 | 342,000 | 2, 9000, 17999 |
| `ops.run` with head only | 12,028 | 4,393 | 2 |
| `ops.run` with both ends | 12,029 | 4,394 | 2, 17999 |
| `logs.read` with literal FAIL | 156 | 57 | 2, 9000, 17999 |

Both command previews keep 12,000 characters, plus an omission marker. Keeping both ends catches a late failure but still misses the one in the middle. If you know what to look for, a single search returns all three matching lines with **98.7% fewer output tokens** than the head-only preview on this fixture. A filter can miss a differently worded failure. Check coverage and inspect nearby lines before making a decision.

The count covers the stdout or output string only, with the omission marker when present. It excludes tool arguments, MCP envelopes, metadata, model reasoning and history. The numbers describe this workload and encoding. They do not predict API cost, end-to-end latency, SSH traffic or savings on arbitrary logs.

The same test starts a durable operation, validates its final 104 bytes and checks that compact status returns **0 bytes of repeated stdout** where default status returns 12,000. Compact status still carries metadata. Cleanup must report output removal. Use `npm run benchmark` separately to measure local timings and memory on your hardware.
