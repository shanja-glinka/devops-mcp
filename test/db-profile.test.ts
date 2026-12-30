import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { AgentsFileManager } from "../src/agents-file.js";
import type { AppConfig } from "../src/config.js";
import { DevopsService } from "../src/devops-service.js";

type DbResolvers = {
  resolvePostgresProfile(stand?: string, profile?: string): Promise<unknown>;
  resolveMongoProfile(stand?: string, profile?: string): Promise<unknown>;
  resolveRedisProfile(stand?: string, profile?: string): Promise<unknown>;
  requireDbWrite(confirm: unknown, toolName: string): void;
};

function makeConfig(root: string, localConfig: AppConfig["localConfig"]): AppConfig {
  return {
    rootDir: root,
    agentsFilePath: path.join(root, "AGENTS.md"),
    logDir: path.join(root, ".logs"),
    reportsDir: path.join(root, "reports"),
    runbooksDir: path.join(root, "runbooks"),
    templatesDir: path.join(root, "templates"),
    safeMode: true,
    permissions: { dbWrite: true },
    commandTimeoutMs: 1_000,
    maxOutputChars: 10_000,
    sshIdleMs: 5_000,
    localConfig
  };
}

test("database resolvers never borrow the sole profile from another stand", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-db-stand-"));
  const agentsPath = path.join(root, "AGENTS.md");
  try {
    await fs.writeFile(agentsPath, "# test\n", "utf8");
    const service = new DevopsService(makeConfig(root, {
      databases: {
        postgres: { staging: { host: "pg.staging", user: "postgres" } },
        mongodb: { staging: { host: "mongo.staging" } },
        redis: { staging: { host: "redis.staging" } }
      }
    }), new AgentsFileManager(agentsPath), {} as never) as unknown as DbResolvers;

    await assert.rejects(service.resolvePostgresProfile("production"), /No Postgres profile configured for stand production/);
    await assert.rejects(service.resolveMongoProfile("production"), /No MongoDB profile configured for stand production/);
    await assert.rejects(service.resolveRedisProfile("production"), /No Redis profile configured for stand production/);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("an empty qualified legacy database host never falls back to localhost", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-empty-legacy-db-"));
  const agentsPath = path.join(root, "AGENTS.md");
  try {
    await fs.writeFile(agentsPath, [
      "POSTGRES_HOST__production=",
      "MONGO_HOST__production=",
      "REDIS_HOST__production=",
      ""
    ].join("\n"), "utf8");
    const service = new DevopsService(makeConfig(root, {}), new AgentsFileManager(agentsPath), {} as never) as unknown as DbResolvers;
    await assert.rejects(service.resolvePostgresProfile("production"), /No legacy POSTGRES database profile/);
    await assert.rejects(service.resolveMongoProfile("production"), /No legacy MONGO database profile/);
    await assert.rejects(service.resolveRedisProfile("production"), /No legacy REDIS database profile/);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("database profiles reject malformed ports and Redis database indexes", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-db-values-"));
  const agentsPath = path.join(root, "AGENTS.md");
  try {
    await fs.writeFile(agentsPath, "# test\n", "utf8");
    const invalidPort = new DevopsService(makeConfig(root, {
      databases: { postgres: { production: { host: "pg", user: "postgres", port: 0 } } }
    }), new AgentsFileManager(agentsPath), {} as never) as unknown as DbResolvers;
    await assert.rejects(invalidPort.resolvePostgresProfile("production"), /integer between 1 and 65535/);

    const malformedPort = new DevopsService(makeConfig(root, {
      databases: { mongodb: { production: { host: "mongo", port: "27017junk" as never } } }
    }), new AgentsFileManager(agentsPath), {} as never) as unknown as DbResolvers;
    await assert.rejects(malformedPort.resolveMongoProfile("production"), /integer between 1 and 65535/);

    const invalidDb = new DevopsService(makeConfig(root, {
      databases: { redis: { production: { host: "redis", db: -1 } } }
    }), new AgentsFileManager(agentsPath), {} as never) as unknown as DbResolvers;
    await assert.rejects(invalidDb.resolveRedisProfile("production"), /non-negative integer/);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("redis.create_user rejects inline-protocol injection before opening a connection", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-redis-acl-"));
  const agentsPath = path.join(root, "AGENTS.md");
  const previous = process.env.TEST_REDIS_ACL_PASSWORD;
  try {
    await fs.writeFile(agentsPath, "# test\n", "utf8");
    const service = new DevopsService(makeConfig(root, {}), new AgentsFileManager(agentsPath), {} as never);
    await assert.rejects(service.redisCreateUser({
      confirm: true,
      username: "reader",
      password_auth: "env:TEST_REDIS_ACL_PASSWORD",
      key_pattern: "~* +@all"
    }), /one Redis ACL key pattern/);

    process.env.TEST_REDIS_ACL_PASSWORD = "secret\nACL SETUSER attacker on";
    await assert.rejects(service.redisCreateUser({
      confirm: true,
      username: "reader",
      password_auth: "env:TEST_REDIS_ACL_PASSWORD",
      key_pattern: "~app:*"
    }), /unsafe for the redis-cli inline protocol/);
  } finally {
    if (previous === undefined) {
      delete process.env.TEST_REDIS_ACL_PASSWORD;
    } else {
      process.env.TEST_REDIS_ACL_PASSWORD = previous;
    }
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("database writes use per-call confirmation instead of a restart-time permission flag", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-db-write-policy-"));
  const agentsPath = path.join(root, "AGENTS.md");
  try {
    await fs.writeFile(agentsPath, "# test\n", "utf8");
    const config = makeConfig(root, {});
    config.permissions.dbWrite = false;
    const service = new DevopsService(config, new AgentsFileManager(agentsPath), {} as never) as unknown as DbResolvers;
    assert.doesNotThrow(() => service.requireDbWrite(true, "redis.set"));
    assert.throws(() => service.requireDbWrite(false, "redis.set"), /requires confirm=true/);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("legacy qualified database settings fail closed for an unconfigured effective stand", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-legacy-db-stand-"));
  const agentsPath = path.join(root, "AGENTS.md");
  try {
    await fs.writeFile(agentsPath, [
      "POSTGRES_ACTIVE=staging",
      "POSTGRES_HOST__staging=pg.staging",
      "MONGO_ACTIVE=staging",
      "MONGO_HOST__staging=mongo.staging",
      "REDIS_ACTIVE=staging",
      "REDIS_HOST__staging=redis.staging",
      ""
    ].join("\n"), "utf8");
    const service = new DevopsService(
      makeConfig(root, {}),
      new AgentsFileManager(agentsPath),
      {} as never
    ) as unknown as DbResolvers;

    await assert.rejects(service.resolvePostgresProfile("production"), /No legacy POSTGRES database profile configured for stand production/);
    await assert.rejects(service.resolveMongoProfile("production"), /No legacy MONGO database profile configured for stand production/);
    await assert.rejects(service.resolveRedisProfile("production"), /No legacy REDIS database profile configured for stand production/);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});
