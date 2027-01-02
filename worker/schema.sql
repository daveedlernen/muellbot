-- The tables of Müllbot's D1 database, which is bound to the Worker as DB.
-- Run this once in the database's console in Cloudflare. It doesn't touch tables that are already there.

-- keys is "own", "assigned" or "free". own_key is the one the account entered, and assigned_key the one the
-- admin account assigned to it. failed counts the wrong passwords in a row, and locked_until is when a
-- locked username can log in again, in milliseconds.
CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	username TEXT NOT NULL UNIQUE,
	email TEXT,
	password_hash TEXT NOT NULL,
	salt TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	failed INTEGER NOT NULL DEFAULT 0,
	locked_until INTEGER NOT NULL DEFAULT 0,
	keys TEXT NOT NULL DEFAULT 'free',
	own_key TEXT,
	assigned_key TEXT
);

-- Only the SHA-256 hash of a session's token is kept.
CREATE TABLE IF NOT EXISTS sessions (
	token_hash TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_by_user ON sessions (user_id);

-- The page makes a prompt's id, as it does now.
CREATE TABLE IF NOT EXISTS prompts (
	id TEXT NOT NULL,
	user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	text TEXT NOT NULL,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (user_id, id)
);

-- Google Drive. refresh_token is encrypted with the Worker's TOKEN_KEY. email is the Google account's.
CREATE TABLE IF NOT EXISTS google_links (
	user_id TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
	refresh_token TEXT NOT NULL,
	email TEXT,
	connected_at INTEGER NOT NULL
);

-- A sign-in at Google that hasn't come back yet. Only the SHA-256 hash of its state is kept.
CREATE TABLE IF NOT EXISTS google_states (
	state_hash TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	verifier TEXT NOT NULL,
	return_to TEXT NOT NULL,
	expires_at INTEGER NOT NULL
);

-- The files picked with the Google Picker. Müllbot can read only these.
CREATE TABLE IF NOT EXISTS google_docs (
	user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	file_id TEXT NOT NULL,
	name TEXT NOT NULL,
	mime_type TEXT NOT NULL,
	added_at INTEGER NOT NULL,
	PRIMARY KEY (user_id, file_id)
);
