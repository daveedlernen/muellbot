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

-- Connectors: the MCP servers of each account. auth is "none", "token" or "oauth", and secret holds the token,
-- encrypted with the Worker's TOKEN_KEY. protocol is "new", "old" or empty until the server has answered.
-- status is "ready", "signin", "new" or why the tools couldn't be listed, and tools is the list the model gets.
CREATE TABLE IF NOT EXISTS mcp_servers (
	id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	url TEXT NOT NULL,
	auth TEXT NOT NULL,
	secret TEXT,
	protocol TEXT,
	status TEXT NOT NULL,
	tools TEXT,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS mcp_servers_by_user ON mcp_servers (user_id);

-- An MCP sign-in that hasn't come back yet. Only the SHA-256 hash of its state is kept, and details is encrypted.
CREATE TABLE IF NOT EXISTS mcp_states (
	state_hash TEXT PRIMARY KEY,
	server_id TEXT NOT NULL REFERENCES mcp_servers (id) ON DELETE CASCADE,
	verifier TEXT NOT NULL,
	details TEXT NOT NULL,
	return_to TEXT NOT NULL,
	expires_at INTEGER NOT NULL
);
