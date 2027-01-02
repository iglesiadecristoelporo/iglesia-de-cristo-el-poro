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
  if (typeof input !== "string") throw new Error("Secreto Base32 inválido");
  const normalized = input.toUpperCase().replace(/=+$/g, "").replace(/\s/g, "");
  if (!normalized || !/^[A-Z2-7]+$/.test(normalized)) {
    throw new Error("Secreto Base32 inválido");
  }
  if (![0, 2, 4, 5, 7].includes(normalized.length % 8)) {
    throw new Error("Longitud Base32 inválida");
  }
  let bits = 0;
  let value = 0;
  const output = [];
  for (const char of normalized) {
    const index = BASE32_ALPHABET.indexOf(char);
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  if (bits > 0 && (value & ((1 << bits) - 1)) !== 0) {
    throw new Error("Bits de relleno Base32 inválidos");
  }
  return new Uint8Array(output);
}

export async function generateTotp(secret, timestamp = Date.now(), options = {}) {
  const { period = 30, digits = 6, algorithm = "SHA-1" } = options;
  if (!Number.isFinite(timestamp) || timestamp < 0) throw new Error("Marca de tiempo inválida");
  if (!Number.isInteger(period) || period < 1) throw new Error("Periodo TOTP inválido");
  if (![6, 8].includes(digits)) throw new Error("Cantidad de dígitos TOTP inválida");
  if (algorithm !== "SHA-1") throw new Error("Algoritmo TOTP no admitido");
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
  if (!Number.isInteger(digits) || ![6, 8].includes(digits)) {
    throw new Error("Cantidad de dígitos TOTP inválida");
  }
  if (typeof token !== "string" || !new RegExp("^\\d{" + digits + "}$").test(token)) return null;
  if (!Number.isInteger(window) || window < 0 || window > 2) {
    throw new Error("Ventana de verificación TOTP inválida");
  }
  if (!Number.isFinite(timestamp) || timestamp < 0) return null;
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
