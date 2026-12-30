import assert from "node:assert/strict";
import test from "node:test";

import { DevopsService } from "../src/devops-service.js";

type SqlPolicy = { assertSqlReadOnly(query: string): void };
const policy = new DevopsService({} as never, {} as never, {} as never) as unknown as SqlPolicy;

test("Postgres read-only policy accepts bounded SELECT shapes", () => {
  assert.doesNotThrow(() => policy.assertSqlReadOnly("SELECT id, name FROM public.users WHERE active = true"));
  assert.doesNotThrow(() => policy.assertSqlReadOnly("WITH recent AS (SELECT id FROM events) SELECT * FROM recent"));
});

test("Postgres read-only policy rejects writes and side-effecting functions", () => {
  const rejected = [
    "SELECT * INTO archived_users FROM users",
    "WITH changed AS (DELETE FROM users RETURNING *) SELECT * FROM changed",
    "SELECT setval('orders_id_seq', 1)",
    "SELECT pg_terminate_backend(42)",
    "SELECT pg_read_file('/etc/passwd')",
    "SELECT 1; SELECT 2",
    "SELECT 1\n\\! rm -rf / #",
    "SELECT 1\n\\gexec"
  ];
  for (const query of rejected) {
    assert.throws(() => policy.assertSqlReadOnly(query), undefined, query);
  }
});
