import test from "node:test";
import assert from "node:assert/strict";
import { base32Decode, base32Encode, generateTotp, verifyTotp } from "../auth/totp.js";

test("Base32 round-trip", () => {
  const bytes = new TextEncoder().encode("hello!");
  assert.deepEqual(base32Decode(base32Encode(bytes)), bytes);
});

test("TOTP matches RFC 6238 SHA-1 eight-digit test vector", async () => {
  const secret = base32Encode(new TextEncoder().encode("12345678901234567890"));
  assert.equal(await generateTotp(secret, 59000, { digits: 8 }), "94287082");
});

test("TOTP accepts current time step and rejects an incorrect code", async () => {
  const secret = base32Encode(new TextEncoder().encode("12345678901234567890"));
  const timestamp = 1700000000000;
  const token = await generateTotp(secret, timestamp);
  assert.equal(await verifyTotp(secret, token, timestamp), Math.floor(timestamp / 30000));
  assert.equal(await verifyTotp(secret, "000000", timestamp), null);
});

test("TOTP rejects malformed secrets and tokens", async () => {
  assert.throws(() => base32Decode("NOT*BASE32"));
  assert.equal(await verifyTotp("GEZDGNBV", "abc123", 1700000000000), null);
});
