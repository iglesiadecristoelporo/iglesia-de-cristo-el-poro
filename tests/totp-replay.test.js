import test from "node:test";
import assert from "node:assert/strict";
import { consumeTotpCounter } from "../auth/totp-replay.js";

function fakeDb(initialCounter = -1, enabled = 1) {
  let lastCounter = initialCounter;
  return {
    get lastCounter() { return lastCounter; },
    prepare(sql) {
      let values = [];
      return {
        bind(...args) { values = args; return this; },
        async run() {
          const [nextCounter, updatedAt, guardCounter] = values;
          if (sql.startsWith("UPDATE") && enabled === 1 && lastCounter < guardCounter) {
            lastCounter = nextCounter;
            return { success: true, meta: { changes: 1 } };
          }
          return { success: true, meta: { changes: 0 } };
        }
      };
    }
  };
}

test("TOTP counter can be consumed once and older counters are rejected", async () => {
  const db = fakeDb(100);
  assert.equal(await consumeTotpCounter(db, 101, 1700000000000), true);
  assert.equal(db.lastCounter, 101);
  assert.equal(await consumeTotpCounter(db, 101, 1700000000000), false);
  assert.equal(await consumeTotpCounter(db, 100, 1700000000000), false);
  assert.equal(await consumeTotpCounter(db, 102, 1700000000000), true);
});

test("TOTP counter is rejected if setup is not enabled", async () => {
  const db = fakeDb(-1, 0);
  assert.equal(await consumeTotpCounter(db, 101), false);
});

test("TOTP counter rejects invalid values", async () => {
  const db = fakeDb();
  assert.equal(await consumeTotpCounter(db, -1), false);
  assert.equal(await consumeTotpCounter(db, 1.5), false);
  assert.equal(await consumeTotpCounter(db, Number.MAX_SAFE_INTEGER + 1), false);
});
