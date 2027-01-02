const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(bytes) {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return output;
}

export function base32Decode(input) {
  const normalized = input.toUpperCase().replace(/=+$/g, "").replace(/\s/g, "");
  let bits = 0;
  let value = 0;
  const output = [];
  for (const char of normalized) {
    const index = BASE32_ALPHABET.indexOf(char);
    if (index < 0) throw new Error("Secreto Base32 inválido");
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return new Uint8Array(output);
}

export async function generateTotp(secret, timestamp = Date.now(), options = {}) {
  const { period = 30, digits = 6, algorithm = "SHA-1" } = options;
  if (!Number.isInteger(period) || period < 1) throw new Error("Periodo TOTP inválido");
  if (![6, 8].includes(digits)) throw new Error("Cantidad de dígitos TOTP inválida");
  const counter = Math.floor(timestamp / 1000 / period);
  const message = new Uint8Array(8);
  let remaining = counter;
  for (let i = 7; i >= 0; i--) {
    message[i] = remaining & 255;
    remaining = Math.floor(remaining / 256);
  }
  const key = await crypto.subtle.importKey(
    "raw",
    base32Decode(secret),
    { name: "HMAC", hash: algorithm },
    false,
    ["sign"]
  );
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, message));
  const offset = mac[mac.length - 1] & 15;
  const binary =
    ((mac[offset] & 127) << 24) |
    ((mac[offset + 1] & 255) << 16) |
    ((mac[offset + 2] & 255) << 8) |
    (mac[offset + 3] & 255);
  const otp = binary % (10 ** digits);
  return String(otp).padStart(digits, "0");
}

export async function verifyTotp(secret, token, timestamp = Date.now(), options = {}) {
  const { window = 1, period = 30, digits = 6, algorithm = "SHA-1" } = options;
  if (typeof token !== "string" || !new RegExp("^\\d{" + digits + "}$").test(token)) return null;
  const center = Math.floor(timestamp / 1000 / period);
  let matchedCounter = null;
  for (let offset = -window; offset <= window; offset++) {
    const counter = center + offset;
    if (counter < 0) continue;
    const expected = await generateTotp(secret, counter * period * 1000, { period, digits, algorithm });
    let difference = 0;
    for (let i = 0; i < expected.length; i++) difference |= expected.charCodeAt(i) ^ token.charCodeAt(i);
    if (difference === 0) matchedCounter = counter;
  }
  return matchedCounter;
}
