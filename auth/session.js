const SESSION_TTL_SECONDS = 8 * 60 * 60;
const encoder = new TextEncoder();

function toBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function sha256Base64Url(value) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return toBase64Url(new Uint8Array(digest));
}

function randomToken() {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
}

function safeEqual(left, right) {
  if (typeof left !== "string" || typeof right !== "string" || left.length !== right.length) return false;
  let difference = 0;
  for (let i = 0; i < left.length; i++) difference |= left.charCodeAt(i) ^ right.charCodeAt(i);
  return difference === 0;
}

export function buildSessionCookie(token, maxAge = SESSION_TTL_SECONDS) {
  if (typeof token !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(token)) {
    throw new Error("Token de sesión inválido");
  }
  if (!Number.isInteger(maxAge) || maxAge < 0) throw new Error("Duración de cookie inválida");
  return "__Host-admin_session=" + token +
    "; Path=/; Max-Age=" + maxAge +
    "; Secure; HttpOnly; SameSite=Strict";
}

export function readSessionCookie(cookieHeader) {
  if (typeof cookieHeader !== "string") return null;
  const prefix = "__Host-admin_session=";
  for (const part of cookieHeader.split(";")) {
    const item = part.trim();
    if (item.startsWith(prefix)) {
      const value = item.slice(prefix.length);
      return /^[A-Za-z0-9_-]{43}$/.test(value) ? value : null;
    }
  }
  return null;
}

export async function createAdminSession(db, now = Date.now(), ttlSeconds = SESSION_TTL_SECONDS) {
  if (!Number.isFinite(now) || now < 0) throw new Error("Fecha de sesión inválida");
  if (!Number.isInteger(ttlSeconds) || ttlSeconds < 60 || ttlSeconds > SESSION_TTL_SECONDS) {
    throw new Error("Duración de sesión inválida");
  }
  const sessionToken = randomToken();
  const csrfToken = randomToken();
  const sessionHash = await sha256Base64Url(sessionToken);
  const csrfHash = await sha256Base64Url(csrfToken);
  const createdAt = Math.floor(now / 1000);
  const expiresAt = createdAt + ttlSeconds;

  await db.prepare(
    "INSERT INTO admin_sessions (session_token_hash, csrf_token_hash, created_at, expires_at) VALUES (?, ?, ?, ?)"
  ).bind(sessionHash, csrfHash, createdAt, expiresAt).run();

  return {
    sessionToken,
    csrfToken,
    expiresAt,
    cookie: buildSessionCookie(sessionToken, ttlSeconds)
  };
}

export async function validateAdminSession(db, cookieHeader, now = Date.now()) {
  const token = readSessionCookie(cookieHeader);
  if (!token || !Number.isFinite(now) || now < 0) return null;
  const tokenHash = await sha256Base64Url(token);
  const row = await db.prepare(
    "SELECT csrf_token_hash, expires_at FROM admin_sessions WHERE session_token_hash = ? AND expires_at > ?"
  ).bind(tokenHash, Math.floor(now / 1000)).first();
  if (!row || typeof row.csrf_token_hash !== "string") return null;
  return { csrfTokenHash: row.csrf_token_hash, expiresAt: row.expires_at };
}

export async function verifyAdminCsrf(session, csrfToken) {
  if (!session || typeof session.csrfTokenHash !== "string" || typeof csrfToken !== "string") return false;
  if (!/^[A-Za-z0-9_-]{43}$/.test(csrfToken)) return false;
  const candidateHash = await sha256Base64Url(csrfToken);
  return safeEqual(candidateHash, session.csrfTokenHash);
}

export async function deleteAdminSession(db, cookieHeader) {
  const token = readSessionCookie(cookieHeader);
  if (!token) return;
  const tokenHash = await sha256Base64Url(token);
  await db.prepare("DELETE FROM admin_sessions WHERE session_token_hash = ?").bind(tokenHash).run();
}

export function expiredSessionCookie() {
  return "__Host-admin_session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict";
}
