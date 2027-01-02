import { base32Decode } from "./totp.js";

const VERSION = "v1";
const AAD = new TextEncoder().encode("iglesia-elporo:totp-secret:v1");

function encodeBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function decodeBase64Url(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error("Clave de cifrado inválida");
  }
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  let binary;
  try {
    binary = atob(padded);
  } catch {
    throw new Error("Clave de cifrado inválida");
  }
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

async function importEncryptionKey(encodedKey, usages) {
  const rawKey = decodeBase64Url(encodedKey);
  if (rawKey.length !== 32) throw new Error("ADMIN_ENCRYPTION_KEY debe contener 32 bytes");
  return crypto.subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, usages);
}

export async function encryptTotpSecret(secret, encodedKey) {
  if (typeof secret !== "string") throw new Error("Secreto TOTP inválido");
  base32Decode(secret);
  const key = await importEncryptionKey(encodedKey, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(secret);
  const encrypted = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: AAD, tagLength: 128 },
    key,
    plaintext
  ));
  return [VERSION, encodeBase64Url(iv), encodeBase64Url(encrypted)].join(".");
}

export async function decryptTotpSecret(envelope, encodedKey) {
  if (typeof envelope !== "string") throw new Error("Secreto cifrado inválido");
  const parts = envelope.split(".");
  if (parts.length !== 3 || parts[0] !== VERSION) throw new Error("Formato de secreto cifrado inválido");
  const iv = decodeBase64Url(parts[1]);
  const encrypted = decodeBase64Url(parts[2]);
  if (iv.length !== 12 || encrypted.length < 17) throw new Error("Secreto cifrado inválido");
  const key = await importEncryptionKey(encodedKey, ["decrypt"]);
  let plaintext;
  try {
    plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: AAD, tagLength: 128 },
      key,
      encrypted
    );
  } catch {
    throw new Error("No fue posible descifrar el secreto TOTP");
  }
  const secret = new TextDecoder("utf-8", { fatal: true }).decode(plaintext);
  base32Decode(secret);
  return secret;
}
