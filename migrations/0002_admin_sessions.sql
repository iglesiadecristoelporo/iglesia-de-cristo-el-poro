-- Sesiones opacas y protección CSRF para el panel administrativo.
-- Los tokens en claro nunca se almacenan en D1.
CREATE TABLE IF NOT EXISTS admin_sessions (
  session_token_hash TEXT PRIMARY KEY,
  csrf_token_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires_at
  ON admin_sessions (expires_at);
