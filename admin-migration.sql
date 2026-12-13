CREATE TABLE IF NOT EXISTS owner_sessions (id TEXT PRIMARY KEY, created INTEGER NOT NULL, expires INTEGER NOT NULL, browser TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS owner_sessions_expires ON owner_sessions(expires);
CREATE TABLE IF NOT EXISTS owner_totp_used (step INTEGER PRIMARY KEY);
CREATE TABLE IF NOT EXISTS site_visitors (id TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, visits INTEGER NOT NULL, path TEXT NOT NULL, country TEXT NOT NULL, banned INTEGER NOT NULL DEFAULT 0, reason TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS site_visitors_last_seen ON site_visitors(last_seen DESC);
CREATE TABLE IF NOT EXISTS panel_audit (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS panel_audit_target ON panel_audit(target, id DESC);
