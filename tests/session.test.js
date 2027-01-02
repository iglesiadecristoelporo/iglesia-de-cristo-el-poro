import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import {
  buildSessionCookie,
  readSessionCookie,
  createAdminSession,
  validateAdminSession,
  verifyAdminCsrf,
  deleteAdminSession,
  expiredSessionCookie
} from "../auth/session.js";

if (!globalThis.crypto) globalThis.crypto = webcrypto;

function fakeDb() {
  const rows = new Map();
  return {
    rows,
    prepare(sql) {
      let values = [];
      return {
        bind(...args) {
          values = args;
          return this;
        },
        async run() {
          if (sql.startsWith("INSERT")) {
            rows.set(values[0], {
              csrf_token_hash: values[1],
              created_at: values[2],
              expires_at: values[3]
            });
          } else if (sql.startsWith("DELETE")) {
            rows.delete(values[0]);
          }
          return { success: true };
        },
        async first() {
          const row = rows.get(values[0]) ?? null;
          if (!row) return null;
          if (sql.includes("expires_at > ?") && !(row.expires_at > values[1])) return null;
          return row;
        }
      };
    }
  };
}

test("Session cookie uses Secure, HttpOnly, SameSite=Strict and __Host-", () => {
  const token = "A".repeat(43);
  const cookie = buildSessionCookie(token);
  assert.match(cookie, /^__Host-admin_session=/);
  assert.match(cookie, /; Path=\//);
  assert.match(cookie, /; Secure/);
  assert.match(cookie, /; HttpOnly/);
  assert.match(cookie, /; SameSite=Strict/);
  assert.equal(readSessionCookie("other=x; " + cookie.split(";")[0]), token);
  assert.equal(readSessionCookie("__Host-admin_session=invalid"), null);
});

test("Session stores only token hashes and validates before expiration", async () => {
  const db = fakeDb();
  const now = 1700000000000;
  const session = await createAdminSession(db, now);
  assert.equal(db.rows.size, 1);
  assert.equal(db.rows.has(session.sessionToken), false);
  const cookieHeader = session.cookie.split(";")[0];
  const stored = [...db.rows.entries()][0];
  assert.notEqual(stored[0], session.sessionToken);
  assert.notEqual(stored[1].csrf_token_hash, session.csrfToken);
  assert.ok(await validateAdminSession(db, cookieHeader, now));
  assert.equal(await validateAdminSession(db, cookieHeader, now + 8 * 60 * 60 * 1000), null);
});

test("CSRF token is required and validated against the session", async () => {
  const db = fakeDb();
  const session = await createAdminSession(db, 1700000000000);
  const record = await validateAdminSession(db, session.cookie.split(";")[0], 1700000000000);
  assert.equal(await verifyAdminCsrf(record, session.csrfToken), true);
  assert.equal(await verifyAdminCsrf(record, "B".repeat(43)), false);
  assert.equal(await verifyAdminCsrf(record, ""), false);
});

test("Session deletion invalidates the cookie and expired cookie clears it", async () => {
  const db = fakeDb();
  const session = await createAdminSession(db, 1700000000000);
  const cookieHeader = session.cookie.split(";")[0];
  await deleteAdminSession(db, cookieHeader);
  assert.equal(await validateAdminSession(db, cookieHeader, 1700000000000), null);
  assert.match(expiredSessionCookie(), /Max-Age=0/);
});

test("Session rejects invalid lifetime and malformed cookies", async () => {
  const db = fakeDb();
  await assert.rejects(() => createAdminSession(db, Date.now(), 30));
  assert.equal(await validateAdminSession(db, "bad cookie"), null);
});
