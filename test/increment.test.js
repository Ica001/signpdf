import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { Hono } from "hono";
import { createIncrementRouter } from "../src/increment.js";

process.env.JWT_SECRET ??= "increment-test-secret-with-at-least-32-bytes";
const { authMiddleware, getToken } = await import("../src/auth/index.js");
const migration = readFileSync(
  new URL("../migrations/002_global_download_counter.sql", import.meta.url),
  "utf8",
);

function createTestServer(databasePath = ":memory:") {
  const db = new DatabaseSync(databasePath);
  db.exec(migration);

  const app = new Hono();
  app.use("*", authMiddleware);
  app.route("/", createIncrementRouter(db));

  const token = getToken("test-user");
  const increment = () =>
    app.request("/increment", {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
    });

  return { app, db, increment };
}

test("increments the global count once and returns it as a string", async () => {
  const { db, increment } = createTestServer();

  try {
    const response = await increment();

    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { count: "1" });
    assert.equal(
      db.prepare("SELECT count FROM global_download_counter WHERE id = 1").get()
        .count,
      1,
    );
  } finally {
    db.close();
  }
});

test("persists the count when the database connection is reopened", async () => {
  const directory = mkdtempSync(join(tmpdir(), "pdfkit-counter-"));
  const databasePath = join(directory, "counter.db");
  const { db, increment } = createTestServer(databasePath);

  try {
    const response = await increment();
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { count: "1" });
  } finally {
    db.close();
  }

  try {
    const reopenedDb = new DatabaseSync(databasePath);
    try {
      assert.equal(
        reopenedDb
          .prepare("SELECT count FROM global_download_counter WHERE id = 1")
          .get().count,
        1,
      );
    } finally {
      reopenedDb.close();
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("parallel requests all increment the same global count", async () => {
  const { db, increment } = createTestServer();
  const requestCount = 40;

  try {
    const responses = await Promise.all(
      Array.from({ length: requestCount }, () => increment()),
    );

    assert.ok(responses.every((response) => response.status === 200));
    const counts = await Promise.all(
      responses.map(async (response) => (await response.json()).count),
    );
    assert.deepEqual(
      counts.map(Number).sort((a, b) => a - b),
      Array.from({ length: requestCount }, (_, index) => index + 1),
    );
    assert.equal(
      db.prepare("SELECT count FROM global_download_counter WHERE id = 1").get()
        .count,
      requestCount,
    );
  } finally {
    db.close();
  }
});

test("increments the counter without authentication", async () => {
  const { app, db } = createTestServer();

  try {
    const response = await app.request("/increment", { method: "POST" });
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { count: "1" });
    assert.equal(
      db.prepare("SELECT count FROM global_download_counter WHERE id = 1").get()
        .count,
      1,
    );
  } finally {
    db.close();
  }
});
