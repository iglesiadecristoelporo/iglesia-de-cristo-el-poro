import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { base32Encode } from "../auth/totp.js";
import { encryptTotpSecret, decryptTotpSecret } from "../auth/secret-crypto.js";

if (!globalThis.crypto) globalThis.crypto = webcrypto;

function base64Url(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

test("AES-GCM encrypts and decrypts a TOTP secret", async () => {
  const key = base64Url(webcrypto.getRandomValues(new Uint8Array(32)));
  const secret = base32Encode(new TextEncoder().encode("a sufficiently long test secret"));
  const encrypted = await encryptTotpSecret(secret, key);
  assert.notEqual(encrypted, secret);
  assert.equal(await decryptTotpSecret(encrypted, key), secret);
});

test("AES-GCM uses a fresh IV for each encryption", async () => {
  const key = base64Url(webcrypto.getRandomValues(new Uint8Array(32)));
  const secret = base32Encode(new TextEncoder().encode("another test secret"));
  const first = await encryptTotpSecret(secret, key);
  const second = await encryptTotpSecret(secret, key);
  assert.notEqual(first, second);
});

test("AES-GCM rejects a wrong key and tampered ciphertext", async () => {
  const key = base64Url(webcrypto.getRandomValues(new Uint8Array(32)));
  const wrongKey = base64Url(webcrypto.getRandomValues(new Uint8Array(32)));
  const secret = base32Encode(new TextEncoder().encode("secret for authentication"));
  const encrypted = await encryptTotpSecret(secret, key);
  await assert.rejects(() => decryptTotpSecret(encrypted, wrongKey));
  const parts = encrypted.split(".");
  const data = parts[2];
  parts[2] = (data[0] === "A" ? "B" : "A") + data.slice(1);
  await assert.rejects(() => decryptTotpSecret(parts.join("."), key));
});

test("AES-GCM rejects invalid key sizes and malformed envelopes", async () => {
  await assert.rejects(() => encryptTotpSecret("JBSWY3DPEHPK3PXP", base64Url(new Uint8Array(16))));
  await assert.rejects(() => decryptTotpSecret("v2.invalid.invalid", base64Url(new Uint8Array(32))));
});
