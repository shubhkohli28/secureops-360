import assert from "node:assert/strict";
import { test } from "node:test";
import { migrationUrl } from "../scripts/vercel-migrate.mjs";

test("production only, fail closed on missing configuration", () => {
  assert.equal(migrationUrl({}), null);
  assert.equal(migrationUrl({ VERCEL_ENV: "preview", DATABASE_URL: "invalid" }), null);
  assert.throws(() => migrationUrl({ VERCEL_ENV: "production" }), /DATABASE_URL/);
});

test("use the same Neon endpoint without pooling, retain SSL and credentials", () => {
  const direct = "postgresql://user:p%40ss@ep-example.us-east-2.aws.neon.tech/lab?sslmode=require";
  const env = { VERCEL_ENV: "production", DATABASE_URL: direct.replace(".us-", "-pooler.us-") };
  assert.equal(migrationUrl(env), direct);
  assert.equal(migrationUrl({ ...env, DATABASE_URL: direct }), direct);
  const local = "postgresql://localhost:5432/lab";
  assert.equal(migrationUrl({ ...env, DATABASE_URL: local }), local);
});
