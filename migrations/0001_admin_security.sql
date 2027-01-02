-- Esquema inicial para la autenticación del panel privado.
-- No contiene contraseñas, códigos TOTP ni secretos reales.

CREATE TABLE IF NOT EXISTS admin_security (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  totp_secret_ciphertext TEXT,
  totp_enabled INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0, 1)),
  last_totp_counter INTEGER NOT NULL DEFAULT -1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_login_attempts (
  attempt_key TEXT PRIMARY KEY,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  window_started_at INTEGER NOT NULL,
  blocked_until INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_admin_login_attempts_blocked_until
  ON admin_login_attempts (blocked_until);
