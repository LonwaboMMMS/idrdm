-- Reverb Identity migration ledger.
-- Existing identity tables were created manually before migrations were introduced.
-- This table records migrations applied from this point forward.
CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
