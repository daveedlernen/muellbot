// A Cloudflare Worker for Müllbot. It keeps the accounts and their saved prompts in a D1 database,
// passes LLM requests on to OpenRouter with the right key for each account, reads and edits this
// repository on GitHub, and serves experimental builds of any branch behind its own page's
// password. The keys and the token never reach the browser.
//
// The D1 database is bound to the Worker as DB, and worker/schema.sql makes its tables.
//
// These are secrets in the Worker's settings. They never go in this file:
//   DAVEED_PASSWORD   the password of the Worker's own page, at least 10 characters. It opens
//                     experimental builds, and is enough for their chats. It has nothing to do
//                     with the accounts
//   LLM_KEY           an OpenRouter key. Experimental builds opened with DAVEED_PASSWORD use it, and
//                     accounts without a key use it for free models only
//   GITHUB_TOKEN      a fine-grained GitHub token for this repository only, with Contents set to
//                     read and write. It serves the experimental builds and does the editing
//   INVITE_CODE       what a new account needs to be made
//   ADMIN             the username of the admin account, which picks each account's key
//   EDITORS           the usernames that can use the editing tools, separated by commas
//   TOKEN_KEY         at least 32 random characters. The connectors' tokens are kept in D1 encrypted with it

const OPENROUTER = "https://openrouter.ai/api/v1";
const PAGES = "https://daveedlernen.github.io";
// What the page can ask OpenRouter for: replies, speech to text and text to speech.
const PASSED_ON = ["/chat/completions", "/audio/transcriptions", "/audio/speech"];
const SHORTEST_PAGE_PASSWORD = 10;
const SHORTEST_PASSWORD = 18;
const LONGEST_PASSWORD = 256;
const HASH_ROUNDS = 100000;
const SESSION_DAYS = 30;
// After this many wrong passwords in a row, a username is locked for LOCKED_MINUTES.
const MOST_TRIES = 5;
const LOCKED_MINUTES = 15;
// What each account's key is: its own, one the admin assigned, or none, which means free models only.
const KEY_CHOICES = ["own", "assigned", "free"];
const REPOSITORY = "https://api.github.com/repos/daveedlernen/muellbot";
// Every edit goes to this branch. When it doesn't exist, the first edit creates it from START_BRANCH.
const EDIT_BRANCH = "muellbot-edits";
const START_BRANCH = "dev";
// The cookie that the Worker's page sets once its password is entered. It opens the experimental builds.
const BUILD_COOKIE = "muellbot_build";
const BUILD_DAYS = 30;

export default {
	async fetch(request, env) {
		const { pathname } = new URL(request.url);
		if (pathname === "/" && request.method === "GET") {
			return new Response(WORKER_PAGE, { headers: PAGE_HEADERS });
		}
		if (pathname.startsWith("/build/") && pathname !== "/build/status" && request.method === "GET") {
			return serveBuild(request, env);
		}
		// What an MCP sign-in reads to learn about Müllbot, when it takes client metadata documents.
		if (pathname === "/mcp/client.json" && request.method === "GET") {
			return Response.json(clientMetadata(new URL(request.url).origin), { headers: { "Cache-Control": "max-age=3600" } });
		}
		// The sign-in page sends the browser here, so the answer is a page or a redirect.
		if (pathname === "/mcp/callback" && request.method === "GET") {
			try {
				return await mcpCallback(request, env);
			} catch (error) {
				if (!(error instanceof Response)) {
					throw error;
				}
				return new Response((await error.json()).worker, { status: error.status, headers: { "Content-Type": "text/plain; charset=utf-8" } });
			}
		}

		let reply;
		try {
			reply = request.method === "OPTIONS" ? new Response(null, { status: 204 }) : await answer(pathname, request, env);
		} catch (error) {
			// What the helpers throw is already an answer.
			if (!(error instanceof Response)) {
				throw error;
			}
			reply = error;
		}
		// Browsers only let main's page read the answer when this names the site it's on. An experimental build is
		// served by the Worker itself, so it needs none of this.
		if (request.headers.get("Origin") === PAGES) {
			reply.headers.set("Access-Control-Allow-Origin", PAGES);
			reply.headers.set("Access-Control-Allow-Headers", "Authorization, Content-Type");
			reply.headers.set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE");
			reply.headers.set("Access-Control-Max-Age", "86400");
		}
		reply.headers.set("Vary", "Origin");
		return reply;
	},
};

const PAGE_HEADERS = {
	"Content-Type": "text/html; charset=utf-8",
	"Referrer-Policy": "no-referrer",
	"X-Frame-Options": "DENY",
	"Cache-Control": "no-store",
};

async function answer(pathname, request, env) {
	const route = request.method + " " + pathname;
	// These need no account.
	if (route === "POST /signup") {
		return signUp(request, env);
	}
	if (route === "POST /login") {
		return logIn(request, env);
	}
	if (route === "POST /build/login") {
		return openBuilds(request, env);
	}
	if (route === "GET /build/status") {
		return Response.json({ open: await buildIsOpen(request, env) });
	}
	if (route === "GET /me") {
		const user = await findUser(request, env);
		return Response.json({ user: user && describe(user, env), build: !user && await buildIsOpen(request, env) });
	}

	// The rest need an account, or the Worker page's password for an experimental build.
	const user = await findUser(request, env);
	const build = !user && await buildIsOpen(request, env);
	if (!user && !build) {
		return problem(401, "Log in again.");
	}
	if (PASSED_ON.includes(pathname) && request.method === "POST") {
		return askOpenRouter(pathname, request, env, user);
	}
	if (route === "GET /key") {
		return showUsage(env, user);
	}
	if (!user) {
		return problem(403, "This needs an account. Log in first.");
	}

	if (route === "POST /logout") {
		await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await tokenHash(request)).run();
		return Response.json({ ok: true });
	}
	if (route === "PUT /me") {
		return changeAccount(request, env, user);
	}
	if (route === "POST /me/password") {
		return changePassword(request, env, user);
	}
	if (route === "PUT /me/key") {
		const { key } = await readJson(request);
		if (typeof key !== "string") {
			return problem(400, "The key has to be text.");
		}
		await env.DB.prepare("UPDATE users SET own_key = ? WHERE id = ?").bind(key.trim() || null, user.id).run();
		return Response.json({ user: describe({ ...user, own_key: key.trim() || null }, env) });
	}

	if (route === "GET /prompts") {
		const { results } = await env.DB.prepare("SELECT id, name, text, updated_at FROM prompts WHERE user_id = ? ORDER BY updated_at")
			.bind(user.id).all();
		return Response.json({ prompts: results });
	}
	const promptId = pathname.match(/^\/prompts\/([A-Za-z0-9-]{1,64})$/)?.[1];
	if (promptId && request.method === "PUT") {
		const { name, text } = await readJson(request);
		if (typeof name !== "string" || typeof text !== "string" || !name.trim() || !text.trim()) {
			return problem(400, "Fill in the name and the system prompt.");
		}
		// When two devices edit the same prompt, the later save wins.
		await env.DB.prepare("INSERT INTO prompts (id, user_id, name, text, updated_at) VALUES (?, ?, ?, ?, ?) "
			+ "ON CONFLICT (user_id, id) DO UPDATE SET name = excluded.name, text = excluded.text, updated_at = excluded.updated_at")
			.bind(promptId, user.id, name.trim(), text.trim(), Date.now()).run();
		return Response.json({ ok: true });
	}
	if (promptId && request.method === "DELETE") {
		await env.DB.prepare("DELETE FROM prompts WHERE user_id = ? AND id = ?").bind(user.id, promptId).run();
		return Response.json({ ok: true });
	}

	if (pathname.startsWith("/mcp/")) {
		return connectors(pathname, request, env, user);
	}
	if (route === "GET /docs/tools") {
		return Response.json({ tools: await connectorTools(env, user) });
	}
	if (route === "POST /docs/call") {
		const { name, arguments: input } = await readJson(request);
		return Response.json({ result: await useConnectorTool(env, user, String(name ?? ""), input && typeof input === "object" ? input : {}) });
	}

	if (pathname === "/admin/accounts" || pathname.startsWith("/admin/accounts/")) {
		if (!isAdmin(user, env)) {
			return problem(403, "Only the admin account can do this.");
		}
		return admin(pathname, request, env);
	}

	const tool = { "GET /files": listFiles, "GET /file": readFile, "POST /edit": editFile }[route];
	if (tool) {
		if (!names(env.EDITORS).includes(user.username)) {
			return problem(403, "This account can't use the editing tools.");
		}
		return Response.json(await tool(request, env));
	}
	return problem(404, "The Worker doesn't know this request.");
}

// What the page learns about an account. The keys themselves never go back to it.
function describe(user, env) {
	return {
		username: user.username,
		email: user.email ?? "",
		admin: isAdmin(user, env),
		keys: user.keys,
		hasOwnKey: Boolean(user.own_key),
		editor: names(env.EDITORS).includes(user.username),
	};
}

function names(list) {
	return (list ?? "").split(",").map((name) => name.trim().toLowerCase()).filter(Boolean);
}

function isAdmin(user, env) {
	return Boolean(user) && (env.ADMIN ?? "").trim().toLowerCase() === user.username;
}

async function readJson(request) {
	try {
		const data = await request.json();
		if (data && typeof data === "object") {
			return data;
		}
	} catch {}
	throw problem(400, "The request isn't valid JSON.");
}

// Usernames are kept in lowercase, so Anna and anna are the same account.
function cleanUsername(username) {
	if (typeof username !== "string" || !/^[a-z0-9._-]{1,32}$/.test(username.trim().toLowerCase())) {
		throw problem(400, "A username is 1 to 32 letters, digits, dots, dashes or underscores.");
	}
	return username.trim().toLowerCase();
}

// Any characters count, but there have to be enough of them.
function checkNewPassword(password) {
	if (typeof password !== "string" || [...password].length < SHORTEST_PASSWORD) {
		throw problem(400, `A password needs at least ${SHORTEST_PASSWORD} characters.`);
	}
	if ([...password].length > LONGEST_PASSWORD) {
		throw problem(400, `A password can have at most ${LONGEST_PASSWORD} characters.`);
	}
}

async function signUp(request, env) {
	const { username, password, invite } = await readJson(request);
	const code = (env.INVITE_CODE ?? "").trim();
	if (!code) {
		return problem(500, "INVITE_CODE is missing in the Worker, so no account can be made.");
	}
	if (typeof invite !== "string" || !await same(invite.trim(), code)) {
		return problem(403, "That invite code isn't right.");
	}
	const name = cleanUsername(username);
	checkNewPassword(password);
	const salt = randomText(16);
	const id = crypto.randomUUID();
	try {
		await env.DB.prepare("INSERT INTO users (id, username, password_hash, salt, created_at) VALUES (?, ?, ?, ?, ?)")
			.bind(id, name, await hashPassword(password, salt), salt, Date.now()).run();
	} catch (error) {
		if (/UNIQUE/i.test(String(error))) {
			return problem(409, "That username is taken.");
		}
		throw error;
	}
	return startSession(env, id);
}

async function logIn(request, env) {
	const { username, password } = await readJson(request);
	const name = typeof username === "string" ? username.trim().toLowerCase() : "";
	const user = name && await env.DB.prepare("SELECT * FROM users WHERE username = ?").bind(name).first();
	const now = Date.now();
	if (user && user.locked_until > now) {
		const minutes = Math.ceil((user.locked_until - now) / 60000);
		return problem(429, `Too many wrong passwords. Try again in ${minutes} minute${minutes === 1 ? "" : "s"}.`);
	}
	// A username that doesn't exist takes as long as a wrong password, so nobody can tell them apart.
	const right = typeof password === "string" && await same(await hashPassword(password, user?.salt ?? "none"), user?.password_hash ?? "");
	if (!user || !right) {
		if (user) {
			const tries = user.failed + 1;
			await env.DB.prepare("UPDATE users SET failed = ?, locked_until = ? WHERE id = ?")
				.bind(tries >= MOST_TRIES ? 0 : tries, tries >= MOST_TRIES ? now + LOCKED_MINUTES * 60000 : 0, user.id).run();
		}
		return problem(401, "That username and password don't match.");
	}
	await env.DB.prepare("UPDATE users SET failed = 0, locked_until = 0 WHERE id = ?").bind(user.id).run();
	return startSession(env, user.id);
}

// A session is a random token that lasts SESSION_DAYS. D1 keeps only its SHA-256 hash.
async function startSession(env, userId) {
	const token = randomText(32);
	const now = Date.now();
	await env.DB.batch([
		env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(now),
		env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
			.bind(await sha256(token), userId, now + SESSION_DAYS * 86400000),
	]);
	const user = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(userId).first();
	return Response.json({ token, user: describe(user, env) });
}

async function tokenHash(request) {
	const token = (request.headers.get("Authorization") ?? "").replace(/^Bearer /, "").trim();
	return token ? sha256(token) : "";
}

// The account whose session token came with the request, or null.
async function findUser(request, env) {
	const hash = await tokenHash(request);
	if (!hash) {
		return null;
	}
	return await env.DB.prepare("SELECT users.* FROM sessions JOIN users ON users.id = sessions.user_id "
		+ "WHERE sessions.token_hash = ? AND sessions.expires_at > ?").bind(hash, Date.now()).first();
}

async function changeAccount(request, env, user) {
	const { email, username } = await readJson(request);
	if (typeof email !== "string" || email.length > 254 || (email.trim() && !/^[^\s@]+@[^\s@]+$/.test(email.trim()))) {
		return problem(400, "That email address doesn't look right.");
	}
	const name = cleanUsername(username);
	try {
		await env.DB.prepare("UPDATE users SET email = ?, username = ? WHERE id = ?").bind(email.trim() || null, name, user.id).run();
	} catch (error) {
		if (/UNIQUE/i.test(String(error))) {
			return problem(409, "That username is taken.");
		}
		throw error;
	}
	return Response.json({ user: describe({ ...user, email: email.trim() || null, username: name }, env) });
}

// Needs the current password. The other sessions of the account end, and this one stays.
async function changePassword(request, env, user) {
	const { current, password } = await readJson(request);
	if (typeof current !== "string" || !await same(await hashPassword(current, user.salt), user.password_hash)) {
		return problem(403, "The current password isn't right.");
	}
	checkNewPassword(password);
	const salt = randomText(16);
	await env.DB.batch([
		env.DB.prepare("UPDATE users SET password_hash = ?, salt = ? WHERE id = ?").bind(await hashPassword(password, salt), salt, user.id),
		env.DB.prepare("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?").bind(user.id, await tokenHash(request)),
	]);
	return Response.json({ ok: true });
}

// The admin account lists every account and picks its key: its own, one the admin assigned, or
// free models only. An assigned key is a separate OpenRouter key made for that person.
async function admin(pathname, request, env) {
	if (pathname === "/admin/accounts" && request.method === "GET") {
		const { results } = await env.DB.prepare("SELECT id, username, email, keys, own_key, assigned_key FROM users ORDER BY username").all();
		return Response.json({ accounts: results.map(({ id, username, email, keys, own_key, assigned_key }) => ({
			id, username, email: email ?? "", keys, hasOwnKey: Boolean(own_key), hasAssignedKey: Boolean(assigned_key),
		})) });
	}
	const id = pathname.match(/^\/admin\/accounts\/([A-Za-z0-9-]{1,64})$/)?.[1];
	if (id && request.method === "PUT") {
		const { keys, assignedKey } = await readJson(request);
		if (!KEY_CHOICES.includes(keys)) {
			return problem(400, "The key choice has to be own, assigned or free.");
		}
		const account = await env.DB.prepare("SELECT assigned_key FROM users WHERE id = ?").bind(id).first();
		if (!account) {
			return problem(404, "There's no such account.");
		}
		// An empty box keeps the key that's there.
		const key = typeof assignedKey === "string" && assignedKey.trim() ? assignedKey.trim() : account.assigned_key;
		if (keys === "assigned" && !key) {
			return problem(400, "Paste the OpenRouter key made for this account first.");
		}
		await env.DB.prepare("UPDATE users SET keys = ?, assigned_key = ? WHERE id = ?").bind(keys, key ?? null, id).run();
		return Response.json({ ok: true });
	}
	return problem(404, "The Worker doesn't know this request.");
}

// The key a request is sent with, as { key, name, free }. free is true when only free models may be used.
function keyFor(user, env) {
	const shared = (env.LLM_KEY ?? "").trim();
	if (!user) {
		if (!shared) {
			throw problem(500, "LLM_KEY is missing in the Worker.");
		}
		return { key: shared, name: "LLM_KEY", free: false };
	}
	if (user.keys === "own" && user.own_key) {
		return { key: user.own_key, name: "This account's key", free: false };
	}
	if (user.keys === "own") {
		throw problem(400, "This account is set to use its own key, but it has none yet.");
	}
	if (user.keys === "assigned" && user.assigned_key) {
		return { key: user.assigned_key, name: "This account's key", free: false };
	}
	if (user.keys === "assigned") {
		throw problem(400, "This account is set to an assigned key, but none has been assigned yet.");
	}
	if (!shared) {
		throw problem(500, "LLM_KEY is missing in the Worker, so free models can't be used.");
	}
	return { key: shared, name: "LLM_KEY", free: true };
}

async function askOpenRouter(pathname, request, env, user) {
	const { key, name, free } = keyFor(user, env);
	// A recording comes as a form, and its Content-Type says where the parts begin.
	const type = request.headers.get("Content-Type") ?? "application/json";
	const sent = await request.arrayBuffer();
	if (free) {
		if (pathname !== "/chat/completions") {
			return problem(403, "This account has no key, so it can only message free models, and voice needs a key.");
		}
		const model = await modelOf(type, sent);
		if (typeof model !== "string" || !model.endsWith(":free")) {
			return problem(403, "This account has no key, so it can only message free models. Their ids end in :free, and Models can add them.");
		}
		let tools = [];
		try {
			tools = JSON.parse(new TextDecoder().decode(sent)).tools ?? [];
		} catch {}
		// OpenRouter charges for every search, so it would go on the Worker's key.
		if (tools.some((tool) => tool?.type === "openrouter:web_search")) {
			return problem(403, "This account has no key, so it can't search the web. Turn off Search the web for this chat.");
		}
	}
	const reply = await fetch(OPENROUTER + pathname, {
		method: "POST",
		headers: { "Authorization": "Bearer " + key, "Content-Type": type },
		body: sent,
	});
	if (reply.status === 401) {
		return problem(502, `OpenRouter doesn't accept ${name}.`);
	}
	let body = reply.body;
	if (!reply.ok) {
		body = await reply.text();
		const refusal = whyRefused(body, Number(reply.headers.get("Retry-After")));
		if (refusal) {
			return problem(502, refusal + "\n\n" + await refusalDetails(pathname, type, sent, reply.status, body, key));
		}
	}
	return new Response(body, {
		status: reply.status,
		headers: { "Content-Type": reply.headers.get("Content-Type") ?? "application/json" },
	});
}

// What the account's key has spent, in dollars. "limit" is null when the key has none. An account on free
// models only gets { free: true } and nothing else.
async function showUsage(env, user) {
	const { key, name, free } = keyFor(user, env);
	if (free) {
		return Response.json({ free: true });
	}
	const reply = await fetch(OPENROUTER + "/key", { headers: { "Authorization": "Bearer " + key } });
	if (reply.status === 401) {
		return problem(502, `OpenRouter doesn't accept ${name}.`);
	}
	if (!reply.ok) {
		return problem(502, `OpenRouter sent back error ${reply.status} for the usage.`);
	}
	const { data } = await reply.json();
	// Only these, because the answer has more about the key.
	const { limit, limit_remaining, limit_reset, usage, usage_daily, usage_weekly, usage_monthly } = data;
	return Response.json({ limit, limit_remaining, limit_reset, usage, usage_daily, usage_weekly, usage_monthly });
}

// Passwords are hashed with PBKDF2-SHA256, HASH_ROUNDS rounds and a salt for each user.
async function hashPassword(password, salt) {
	const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
	const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: new TextEncoder().encode(salt), iterations: HASH_ROUNDS }, material, 256);
	return toHex(new Uint8Array(bits));
}

async function sha256(text) {
	return toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))));
}

function randomText(bytes) {
	return toHex(crypto.getRandomValues(new Uint8Array(bytes)));
}

function toHex(bytes) {
	return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

// Says why OpenRouter refused a request over money. Returns null for anything else, and then the
// page shows OpenRouter's own message.
function whyRefused(text, seconds) {
	let why;
	try {
		why = JSON.parse(text).error.metadata;
	} catch {
		return null;
	}
	switch (why?.limit_source) {
		case "openrouter_in_flight_budget":
			return "OpenRouter is still holding money for your recent requests. Try again in "
				+ (seconds > 0 ? `${seconds} second${seconds === 1 ? "" : "s"}.` : "a moment.");
		case "openrouter_credits":
			return why.reason === "weight_exceeds_budget"
				? "This request could cost more than OpenRouter allows with your balance. Lower Max tokens, use a cheaper model, or add credits."
				: "Your OpenRouter balance can't cover this request. Add credits.";
		case "openrouter_key_limit":
			return "The key has reached its spending limit.";
		default:
			return null;
	}
}

// For debugging a refusal over money: which request it was, what OpenRouter said, and what the
// key has left according to OpenRouter, so the numbers can be compared with the Key usage screen.
async function refusalDetails(pathname, type, sent, status, text, key) {
	const lines = [`Request: ${pathname}, model ${await modelOf(type, sent) ?? "unknown"}`];
	let error = {};
	try {
		error = JSON.parse(text).error ?? {};
	} catch {}
	lines.push(`OpenRouter: status ${status}${error.code ? `, code ${error.code}` : ""}, "${error.message ?? "no message"}"`);
	const metadata = error.metadata ?? {};
	const shown = Object.entries(metadata).filter(([, value]) => value === null || ["string", "number", "boolean"].includes(typeof value));
	if (shown.length) {
		lines.push("OpenRouter's details: " + shown.map(([name, value]) => `${name} ${value}`).join(", "));
	}
	try {
		const answer = await fetch(OPENROUTER + "/key", { headers: { "Authorization": "Bearer " + key } });
		if (answer.ok) {
			const { limit, limit_remaining, limit_reset, usage, usage_daily } = (await answer.json()).data;
			lines.push(`Key now: limit ${money(limit)}, left ${money(limit_remaining)}, resets ${limit_reset ?? "never"}, `
				+ `used today ${money(usage_daily)}, used in all ${money(usage)}`);
		} else {
			lines.push(`Key now: OpenRouter sent back error ${answer.status} for the usage.`);
		}
	} catch {
		lines.push("Key now: OpenRouter didn't answer about the usage.");
	}
	return lines.join("\n");
}

// The model the page asked for, from the JSON or from the recording's form.
async function modelOf(type, sent) {
	try {
		if (type.startsWith("multipart/form-data")) {
			return (await new Response(sent, { headers: { "Content-Type": type } }).formData()).get("model");
		}
		return JSON.parse(new TextDecoder().decode(sent)).model;
	} catch {
		return null;
	}
}

function money(amount) {
	return typeof amount === "number" ? "$" + amount.toFixed(4) : amount === null ? "none" : "unknown";
}


// The next three answer with { refused } when the model can do something about it, and the page
// passes that on to the model.

async function listFiles(request, env) {
	const { name } = await findBranch(env);
	const { body } = await askGitHub(env, `/git/trees/${name}?recursive=1`);
	return { files: body.tree.filter(({ type }) => type === "blob").map(({ path }) => path) };
}

async function readFile(request, env) {
	const path = new URL(request.url).searchParams.get("path") ?? "";
	const { name } = await findBranch(env);
	const { text, refused } = await getFile(env, path, name);
	if (refused) {
		return { refused };
	}
	return text === null ? { refused: `There's no file ${path}.` } : { text };
}

// Replaces "old" with "new" and commits it, or creates the file when "old" is empty.
async function editFile(request, env) {
	const { path, old, new: changed, message } = await request.json();
	if (![path, old, changed].every((value) => typeof value === "string")) {
		return { refused: "path, old_text and new_text all have to be text." };
	}
	if (path.startsWith(".github/workflows/")) {
		return { refused: "Files in .github/workflows can't be changed from here." };
	}
	const branch = await findBranch(env);
	const { text, sha, refused } = await getFile(env, path, branch.name);
	if (refused) {
		return { refused };
	}
	if (text === null && old) {
		return { refused: `There's no file ${path}. To create it, leave old_text empty.` };
	}
	if (text !== null && !old) {
		return { refused: `${path} already exists, so old_text can't be empty.` };
	}
	if (old === changed) {
		return { refused: "old_text and new_text are the same, so there's nothing to change." };
	}
	const start = text === null ? 0 : text.indexOf(old);
	if (start === -1) {
		return { refused: `old_text isn't in ${path}. Read the file again and copy the text exactly.` };
	}
	if (text !== null && text.lastIndexOf(old) !== start) {
		return { refused: `old_text is in ${path} more than once. Include more of the text around it.` };
	}
	if (branch.name !== EDIT_BRANCH) {
		// 422 means that another edit has just created it.
		await askGitHub(env, "/git/refs", { ref: "refs/heads/" + EDIT_BRANCH, sha: branch.sha }, "POST", [422]);
	}
	const whole = text === null ? changed : text.slice(0, start) + changed + text.slice(start + old.length);
	const { status, body } = await askGitHub(env, "/contents/" + encodePath(path), {
		message: (typeof message === "string" && message.trim()) || "Edit " + path,
		content: toBase64(whole),
		branch: EDIT_BRANCH,
		sha,
	}, "PUT", [409, 422]);
	if (status === 409) {
		return { refused: `${path} changed on GitHub in the meantime. Read it again.` };
	}
	if (status === 422) {
		return { refused: `GitHub didn't accept the edit: ${body?.message}` };
	}
	return { commit: { path, url: body.commit.html_url } };
}

// The branch to read from, with its newest commit.
async function findBranch(env) {
	for (const name of [EDIT_BRANCH, START_BRANCH]) {
		const { status, body } = await askGitHub(env, "/git/ref/heads/" + name, null, "GET", [404]);
		if (status !== 404) {
			return { name, sha: body.object.sha };
		}
	}
	throw problem(502, `GitHub has no branch ${START_BRANCH}, or GITHUB_TOKEN isn't for this repository.`);
}

// "text" is null when there's no such file.
async function getFile(env, path, branch) {
	// A ".." would lead out of the files, to GitHub's other addresses.
	if (path.split("/").some((part) => ["", ".", ".."].includes(part))) {
		return { refused: "This isn't a path of a file. A path looks like site/index.html." };
	}
	const { status, body } = await askGitHub(env, `/contents/${encodePath(path)}?ref=${branch}`, null, "GET", [404]);
	if (status === 404) {
		return { text: null };
	}
	if (body.type !== "file") {
		return { refused: `${path} isn't a file.` };
	}
	if (body.encoding !== "base64") {
		return { refused: `${path} is too big to read.` };
	}
	try {
		const bytes = Uint8Array.from(atob(body.content.replace(/\s/g, "")), (letter) => letter.charCodeAt(0));
		return { text: new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes), sha: body.sha };
	} catch {
		return { refused: `${path} isn't a text file.` };
	}
}

// Statuses in "expected" are returned. Any other error stops the work.
async function askGitHub(env, path, data, method = "GET", expected = []) {
	const token = (env.GITHUB_TOKEN ?? "").trim();
	if (!token) {
		throw problem(500, "GITHUB_TOKEN is missing in the Worker.");
	}
	const reply = await fetch(REPOSITORY + path, {
		method,
		headers: { "Authorization": "Bearer " + token, "Accept": "application/vnd.github+json", "User-Agent": "muellbot" },
		...(data ? { body: JSON.stringify(data) } : {}),
	});
	if (reply.status === 401) {
		throw problem(502, "GitHub doesn't accept GITHUB_TOKEN. It may have expired.");
	}
	const body = await reply.json().catch(() => null);
	if (!reply.ok && !expected.includes(reply.status)) {
		throw problem(502, `GitHub sent back error ${reply.status}: ${body?.message ?? "no reason given"}`);
	}
	return { status: reply.status, body };
}

function encodePath(path) {
	return path.split("/").map(encodeURIComponent).join("/");
}

function toBase64(text) {
	let letters = "";
	for (const byte of new TextEncoder().encode(text)) {
		letters += String.fromCharCode(byte);
	}
	return btoa(letters);
}

// Connectors. An account can add MCP servers by their address, and a chat with Use documents on gets the
// servers' tools. OpenRouter doesn't talk to MCP servers, so the Worker does: it lists each server's tools,
// hands them to the page as ordinary function tools, and runs the calls the model makes.
//
// A server can need no sign-in, take a token pasted on the account page, or use the MCP sign-in, which is
// OAuth: the Worker finds the server's authorization server, gets a client id for Müllbot, and opens that
// server's own sign-in page. The tokens are kept in D1 encrypted with TOKEN_KEY, and never go to the page.

const MCP_VERSION = "2026-07-28";
// For servers from before MCP_VERSION, which need the initialize handshake first.
const MCP_OLD_VERSION = "2025-11-25";
const MCP_CLIENT = { name: "Müllbot", version: "1.0.0" };
const MOST_SERVERS = 10;
// OpenRouter takes tool names of up to 64 letters, digits, underscores and dashes.
const LONGEST_TOOL_NAME = 64;
// How much of one tool's answer goes to the model, in characters.
const LONGEST_RESULT = 40000;
const MCP_TIMEOUT = 30000;
const MCP_STATE_MINUTES = 15;

async function connectors(pathname, request, env, user) {
	const route = request.method + " " + pathname;
	if (route === "GET /mcp/servers") {
		const { results } = await env.DB.prepare("SELECT id, name, url, auth, status, tools FROM mcp_servers WHERE user_id = ? ORDER BY name")
			.bind(user.id).all();
		return Response.json({ servers: results.map(({ id, name, url, auth, status, tools }) => ({
			id, name, url, auth, status, tools: JSON.parse(tools ?? "[]").map(({ original }) => original),
		})) });
	}
	if (route === "POST /mcp/servers") {
		sealKeyOrFail(env);
		const { name, url, token } = await readJson(request);
		if (typeof name !== "string" || !name.trim() || name.length > 60) {
			return problem(400, "Give the connector a name of up to 60 characters.");
		}
		let address;
		try {
			address = new URL(url);
		} catch {
			return problem(400, "That isn't a web address. An MCP server's address looks like https://example.com/mcp.");
		}
		if (address.protocol !== "https:" || address.username || address.password || address.hash) {
			return problem(400, "An MCP server's address has to start with https:// and have no # or password in it.");
		}
		const { count } = await env.DB.prepare("SELECT COUNT(*) AS count FROM mcp_servers WHERE user_id = ?").bind(user.id).first();
		if (count >= MOST_SERVERS) {
			return problem(400, `An account can have ${MOST_SERVERS} connectors. Remove one first.`);
		}
		const pasted = typeof token === "string" && token.trim() ? token.trim() : "";
		const server = {
			id: crypto.randomUUID(), user_id: user.id, name: name.trim(), url: address.href,
			auth: pasted ? "token" : "none", secret: pasted ? await seal(env, JSON.stringify({ access_token: pasted })) : null,
		};
		await env.DB.prepare("INSERT INTO mcp_servers (id, user_id, name, url, auth, secret, status, created_at) VALUES (?, ?, ?, ?, ?, ?, 'new', ?)")
			.bind(server.id, user.id, server.name, server.url, server.auth, server.secret, Date.now()).run();
		return Response.json({ server: await refreshTools(env, server) });
	}
	const match = pathname.match(/^\/mcp\/servers\/([A-Za-z0-9-]{1,64})(\/start|\/check)?$/);
	const server = match && await env.DB.prepare("SELECT * FROM mcp_servers WHERE id = ? AND user_id = ?").bind(match[1], user.id).first();
	if (match && !server) {
		return problem(404, "There's no such connector.");
	}
	if (server && request.method === "DELETE" && !match[2]) {
		await env.DB.prepare("DELETE FROM mcp_servers WHERE id = ?").bind(server.id).run();
		return Response.json({ ok: true });
	}
	if (server && request.method === "POST" && match[2] === "/check") {
		return Response.json({ server: await refreshTools(env, server) });
	}
	if (server && request.method === "POST" && match[2] === "/start") {
		const { returnTo } = await readJson(request);
		const origin = new URL(request.url).origin;
		if (typeof returnTo !== "string" || !(returnTo.startsWith(PAGES + "/") || returnTo.startsWith(origin + "/build/"))) {
			return problem(400, "Signing in only works from Müllbot's own page.");
		}
		return Response.json({ url: await startMcpSignIn(env, request, server, returnTo) });
	}
	return problem(404, "The Worker doesn't know this request.");
}

// What the page can show about a server after its tools were asked for.
function shownServer(server, tools, status) {
	return { id: server.id, name: server.name, url: server.url, auth: server.auth, status, tools: tools.map(({ original }) => original) };
}

// Asks the server for its tools and keeps them with the name each gets for the model. status becomes "ready",
// "signin" when the server wants the MCP sign-in, or the reason it didn't work.
async function refreshTools(env, server) {
	let tools = [];
	let status = "ready";
	try {
		const listed = [];
		let cursor;
		do {
			const result = await askMcp(env, server, "tools/list", cursor ? { cursor } : {});
			listed.push(...(result.tools ?? []));
			cursor = result.nextCursor;
		} while (cursor && listed.length < 500);
		const prefix = "m" + server.id.replace(/-/g, "").slice(0, 6) + "_";
		const taken = new Set();
		for (const tool of listed) {
			if (typeof tool?.name !== "string" || !validHeaders(tool.inputSchema)) {
				continue;
			}
			let name = (prefix + tool.name.replace(/[^A-Za-z0-9_-]/g, "_")).slice(0, LONGEST_TOOL_NAME);
			for (let i = 2; taken.has(name); i++) {
				name = name.slice(0, LONGEST_TOOL_NAME - String(i).length) + i;
			}
			taken.add(name);
			tools.push({ name, original: tool.name, description: String(tool.description ?? tool.title ?? tool.name).slice(0, 2000),
				schema: tool.inputSchema && typeof tool.inputSchema === "object" ? tool.inputSchema : { type: "object", properties: {} } });
		}
	} catch (error) {
		status = error instanceof SignInNeeded ? "signin" : error instanceof Response ? (await error.json()).worker : error.message;
		tools = [];
	}
	await env.DB.prepare("UPDATE mcp_servers SET tools = ?, status = ? WHERE id = ?").bind(JSON.stringify(tools), status, server.id).run();
	return shownServer(server, tools, status);
}

// The tools of every ready server, for /docs/tools.
async function connectorTools(env, user) {
	const { results } = await env.DB.prepare("SELECT * FROM mcp_servers WHERE user_id = ? ORDER BY name").bind(user.id).all();
	const tools = [];
	for (const server of results) {
		for (const tool of JSON.parse(server.tools ?? "[]")) {
			tools.push({
				label: `Using ${server.name}`,
				tool: { type: "function", function: { name: tool.name, description: `${tool.description}\n\n(From the connector ${server.name}.)`, parameters: tool.schema } },
			});
		}
	}
	return tools;
}

async function useConnectorTool(env, user, name, input) {
	const { results } = await env.DB.prepare("SELECT * FROM mcp_servers WHERE user_id = ?").bind(user.id).all();
	for (const server of results) {
		const tool = JSON.parse(server.tools ?? "[]").find((tool) => tool.name === name);
		if (!tool) {
			continue;
		}
		try {
			const result = await askMcp(env, server, "tools/call", { name: tool.original, arguments: input }, tool.schema);
			return resultText(result);
		} catch (error) {
			if (error instanceof SignInNeeded) {
				await env.DB.prepare("UPDATE mcp_servers SET status = 'signin' WHERE id = ?").bind(server.id).run();
				return `${server.name} wants a new sign-in. The user can sign in again on their account page.`;
			}
			return `${server.name} couldn't do it: ${error.message}`;
		}
	}
	return `There's no tool ${name}. The connectors may have changed.`;
}

// What a tool's answer says, as text for the model.
function resultText(result) {
	if (result?.resultType === "input_required" || result?.inputRequests) {
		return "The tool asked for more input, which Müllbot can't give yet.";
	}
	const parts = (result?.content ?? []).map((part) => {
		if (part?.type === "text") {
			return part.text;
		}
		if (part?.type === "resource" && typeof part.resource?.text === "string") {
			return `[${part.resource.uri ?? "resource"}]\n${part.resource.text}`;
		}
		if (part?.type === "resource_link") {
			return `[A link to ${part.name ?? part.uri}: ${part.uri}]`;
		}
		return `[A part of type ${part?.type} that Müllbot can't show]`;
	});
	if (!parts.length && result?.structuredContent !== undefined) {
		parts.push(JSON.stringify(result.structuredContent));
	}
	let text = parts.join("\n\n") || "The tool sent back nothing.";
	if (result?.isError) {
		text = "The tool reported an error: " + text;
	}
	return text.length > LONGEST_RESULT ? text.slice(0, LONGEST_RESULT) + "\n\n[Cut here, because the answer was longer.]" : text;
}

class SignInNeeded extends Error {
	constructor(challenge) {
		super("The server wants a sign-in.");
		this.challenge = challenge;
	}
}

// Sends one request to the server and returns its result. A server of MCP_VERSION gets it straight away, and an
// older one after the initialize handshake. Which one a server is, is kept in its row.
async function askMcp(env, server, method, params, schema) {
	let secret = server.secret ? JSON.parse(await unseal(env, server.secret)) : null;
	if (server.auth === "oauth") {
		if (!secret) {
			throw new SignInNeeded();
		}
		secret = await freshToken(env, server, secret);
	}
	const token = secret?.access_token;
	const send = async (body, headers) => {
		const reply = await fetch(server.url, {
			method: "POST",
			headers: {
				"Content-Type": "application/json",
				"Accept": "application/json, text/event-stream",
				...(token ? { "Authorization": "Bearer " + token } : {}),
				...headers,
			},
			body: JSON.stringify(body),
			signal: AbortSignal.timeout(MCP_TIMEOUT),
		});
		if (reply.status === 401 || (reply.status === 403 && /insufficient_scope/.test(reply.headers.get("WWW-Authenticate") ?? ""))) {
			if (server.auth === "token") {
				throw new Error("The server doesn't accept the pasted token.");
			}
			await reply.body?.cancel();
			throw new SignInNeeded(reply.headers.get("WWW-Authenticate") ?? "");
		}
		return reply;
	};

	if (server.protocol !== "old") {
		const body = { jsonrpc: "2.0", id: 1, method, params: { ...params, _meta: {
			"io.modelcontextprotocol/protocolVersion": MCP_VERSION,
			"io.modelcontextprotocol/clientInfo": MCP_CLIENT,
			"io.modelcontextprotocol/clientCapabilities": {},
		} } };
		const reply = await send(body, { "MCP-Protocol-Version": MCP_VERSION, ...requestHeaders(method, params, schema) });
		const answer = await readMcp(reply, 1);
		// A server of an older version doesn't know these headers, and says so with a 400 or 404 that isn't
		// one of MCP_VERSION's own errors.
		const modernError = [-32020, -32601, -32602].includes(answer?.error?.code) || Array.isArray(answer?.error?.data?.supported);
		if (reply.ok || modernError) {
			if (server.protocol !== "new") {
				await env.DB.prepare("UPDATE mcp_servers SET protocol = 'new' WHERE id = ?").bind(server.id).run();
				server.protocol = "new";
			}
			return resultOf(answer);
		}
		if (![400, 404, 405].includes(reply.status) || server.protocol === "new") {
			throw new Error(`The server sent back error ${reply.status}.`);
		}
	}

	// The handshake of MCP_OLD_VERSION and the versions before it.
	const init = await send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {
		protocolVersion: MCP_OLD_VERSION, capabilities: {}, clientInfo: MCP_CLIENT,
	} }, {});
	const session = init.headers.get("Mcp-Session-Id");
	const started = resultOf(await readMcp(init, 1));
	const version = typeof started.protocolVersion === "string" ? started.protocolVersion : MCP_OLD_VERSION;
	const more = { "MCP-Protocol-Version": version, ...(session ? { "Mcp-Session-Id": session } : {}) };
	const note = await send({ jsonrpc: "2.0", method: "notifications/initialized" }, more);
	await note.body?.cancel();
	if (server.protocol !== "old") {
		await env.DB.prepare("UPDATE mcp_servers SET protocol = 'old' WHERE id = ?").bind(server.id).run();
		server.protocol = "old";
	}
	const answer = await readMcp(await send({ jsonrpc: "2.0", id: 2, method, params }, more), 2);
	if (session) {
		// Ends the session. If the server doesn't answer, it ends on its own.
		fetch(server.url, { method: "DELETE", headers: { ...more, ...(token ? { "Authorization": "Bearer " + token } : {}) } }).catch(() => {});
	}
	return resultOf(answer);
}

function resultOf(answer) {
	if (answer?.error) {
		throw new Error(String(answer.error.message ?? "The server sent back an error.").slice(0, 500));
	}
	if (!answer || !("result" in answer)) {
		throw new Error("The server's answer wasn't MCP.");
	}
	return answer.result;
}

// The answer with this id, from JSON or from an event stream. null when there's none.
async function readMcp(reply, id) {
	const type = reply.headers.get("Content-Type") ?? "";
	if (!type.includes("text/event-stream")) {
		return await reply.json().catch(() => null);
	}
	const reader = reply.body.pipeThrough(new TextDecoderStream()).getReader();
	let buffer = "";
	try {
		for (;;) {
			const { value, done } = await reader.read();
			buffer += value ?? "";
			// Events end with an empty line.
			const events = buffer.split(/\r?\n\r?\n/);
			buffer = done ? "" : events.pop();
			for (const event of events) {
				const data = event.split(/\r?\n/).filter((line) => line.startsWith("data:")).map((line) => line.slice(5).replace(/^ /, "")).join("\n");
				try {
					const message = JSON.parse(data);
					if (message?.id === id && ("result" in message || "error" in message)) {
						return message;
					}
				} catch {}
			}
			if (done) {
				return null;
			}
		}
	} finally {
		reader.cancel().catch(() => {});
	}
}

// Mcp-Method, Mcp-Name, and the Mcp-Param- headers that the tool's schema asks for with x-mcp-header.
function requestHeaders(method, params, schema) {
	const headers = { "Mcp-Method": method };
	const name = params.name ?? params.uri;
	if (typeof name === "string") {
		headers["Mcp-Name"] = headerValue(name);
	}
	const walk = (properties, values) => {
		for (const [key, property] of Object.entries(properties ?? {})) {
			const value = values?.[key];
			if (typeof property?.["x-mcp-header"] === "string" && value !== undefined && value !== null) {
				headers["Mcp-Param-" + property["x-mcp-header"]] = headerValue(String(value));
			}
			if (property?.properties && value && typeof value === "object") {
				walk(property.properties, value);
			}
		}
	};
	if (method === "tools/call") {
		walk(schema?.properties, params.arguments);
	}
	return headers;
}

function headerValue(text) {
	if (/^[\x20-\x7e]*$/.test(text) && text.trim() === text && !/^=\?base64\?.*\?=$/.test(text)) {
		return text;
	}
	let letters = "";
	for (const byte of new TextEncoder().encode(text)) {
		letters += String.fromCharCode(byte);
	}
	return "=?base64?" + btoa(letters) + "?=";
}

// A tool whose x-mcp-header marks are against the rules is left out, as MCP asks.
function validHeaders(schema) {
	const seen = new Set();
	const check = (properties) => Object.values(properties ?? {}).every((property) => {
		const mark = property?.["x-mcp-header"];
		if (mark !== undefined) {
			if (typeof mark !== "string" || !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(mark) || seen.has(mark.toLowerCase())
				|| !["string", "integer", "boolean"].includes(property.type)) {
				return false;
			}
			seen.add(mark.toLowerCase());
		}
		return check(property?.properties);
	});
	return check(schema?.properties);
}

// The MCP sign-in. Returns the address of the sign-in page of the server's authorization server.
async function startMcpSignIn(env, request, server, returnTo) {
	sealKeyOrFail(env);
	const origin = new URL(request.url).origin;
	const redirect = origin + "/mcp/callback";
	// The server's 401 says where its metadata is, and which scopes it wants.
	let challenge = "";
	try {
		const reply = await fetch(server.url, { method: "POST", headers: { "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
			"MCP-Protocol-Version": MCP_VERSION, "Mcp-Method": "tools/list" },
			body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: {
				"io.modelcontextprotocol/protocolVersion": MCP_VERSION, "io.modelcontextprotocol/clientInfo": MCP_CLIENT, "io.modelcontextprotocol/clientCapabilities": {} } } }),
			signal: AbortSignal.timeout(MCP_TIMEOUT) });
		challenge = reply.headers.get("WWW-Authenticate") ?? "";
		await reply.body?.cancel();
	} catch {}
	const part = (name) => challenge.match(new RegExp(`${name}="([^"]*)"`))?.[1];
	const address = new URL(server.url);
	const places = [part("resource_metadata"),
		`${address.origin}/.well-known/oauth-protected-resource${address.pathname === "/" ? "" : address.pathname}`,
		`${address.origin}/.well-known/oauth-protected-resource`].filter(Boolean);
	let resource = null;
	for (const place of places) {
		resource = await getJson(place);
		if (resource?.authorization_servers?.length) {
			break;
		}
	}
	if (!resource?.authorization_servers?.length) {
		throw problem(502, `${server.name} doesn't say where to sign in. It may need a token instead: remove it and add it again with one.`);
	}
	const issuer = resource.authorization_servers[0];
	const authorization = await issuerMetadata(issuer);
	if (!authorization?.authorization_endpoint || !authorization?.token_endpoint) {
		throw problem(502, `The sign-in of ${server.name} at ${new URL(issuer).host} couldn't be found.`);
	}
	if (!(authorization.code_challenge_methods_supported ?? []).includes("S256")) {
		throw problem(502, `The sign-in of ${server.name} doesn't support PKCE, which MCP needs, so Müllbot doesn't use it.`);
	}
	// A client id: Müllbot's metadata document if the server takes those, or one it registers for itself.
	let client;
	if (authorization.client_id_metadata_document_supported) {
		client = { client_id: origin + "/mcp/client.json" };
	} else if (authorization.registration_endpoint) {
		const reply = await fetch(authorization.registration_endpoint, {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			// The server picks the client id, so none is sent.
			body: JSON.stringify({ ...clientMetadata(origin), client_id: undefined }),
		});
		const registered = await reply.json().catch(() => null);
		if (!reply.ok || !registered?.client_id) {
			throw problem(502, `${server.name} didn't register Müllbot for its sign-in (error ${reply.status}).`);
		}
		client = { client_id: registered.client_id, client_secret: registered.client_secret,
			method: registered.token_endpoint_auth_method ?? (registered.client_secret ? "client_secret_basic" : "none") };
	} else {
		throw problem(502, `${server.name} only signs in apps it knows already. It may take a token instead: remove it and add it again with one.`);
	}
	const scope = part("scope") ?? (resource.scopes_supported ?? []).join(" ");
	const state = randomText(32);
	const verifier = randomText(32);
	const now = Date.now();
	const canonical = resourceOf(server.url);
	await env.DB.batch([
		env.DB.prepare("DELETE FROM mcp_states WHERE expires_at < ?").bind(now),
		env.DB.prepare("INSERT INTO mcp_states (state_hash, server_id, verifier, details, return_to, expires_at) VALUES (?, ?, ?, ?, ?, ?)")
			.bind(await sha256(state), server.id, verifier, await seal(env, JSON.stringify({
				issuer: authorization.issuer ?? issuer, issParameter: Boolean(authorization.authorization_response_iss_parameter_supported),
				tokenEndpoint: authorization.token_endpoint, client, scope, resource: canonical, redirect,
			})), returnTo, now + MCP_STATE_MINUTES * 60000),
	]);
	const signIn = new URL(authorization.authorization_endpoint);
	for (const [name, value] of Object.entries({
		response_type: "code", client_id: client.client_id, redirect_uri: redirect, state, resource: canonical,
		code_challenge: await challengeOf(verifier), code_challenge_method: "S256", ...(scope ? { scope } : {}),
	})) {
		signIn.searchParams.set(name, value);
	}
	return signIn.href;
}

function clientMetadata(origin) {
	return {
		client_id: origin + "/mcp/client.json",
		client_name: "Müllbot",
		client_uri: PAGES,
		redirect_uris: [origin + "/mcp/callback"],
		grant_types: ["authorization_code", "refresh_token"],
		response_types: ["code"],
		token_endpoint_auth_method: "none",
	};
}

// The server's address as MCP's resource parameter: no # and no / at the end.
function resourceOf(url) {
	const address = new URL(url);
	address.hash = "";
	return address.href.replace(/\/$/, "");
}

// RFC 8414 and OpenID Connect discovery, in the order MCP gives.
async function issuerMetadata(issuer) {
	const address = new URL(issuer);
	const path = address.pathname === "/" ? "" : address.pathname.replace(/\/$/, "");
	const places = path
		? [`${address.origin}/.well-known/oauth-authorization-server${path}`, `${address.origin}/.well-known/openid-configuration${path}`, `${address.origin}${path}/.well-known/openid-configuration`]
		: [`${address.origin}/.well-known/oauth-authorization-server`, `${address.origin}/.well-known/openid-configuration`];
	for (const place of places) {
		const metadata = await getJson(place);
		// The metadata has to be the issuer's own.
		if (metadata?.issuer === issuer || metadata?.issuer === issuer.replace(/\/$/, "")) {
			return metadata;
		}
	}
	return null;
}

async function getJson(url) {
	try {
		const reply = await fetch(url, { headers: { "Accept": "application/json" }, signal: AbortSignal.timeout(MCP_TIMEOUT) });
		return reply.ok ? await reply.json() : null;
	} catch {
		return null;
	}
}

// The sign-in page sends the browser here. It needs no session: the state says whose sign-in it was.
async function mcpCallback(request, env) {
	const address = new URL(request.url);
	const state = address.searchParams.get("state") ?? "";
	const saved = state && await env.DB.prepare("SELECT * FROM mcp_states WHERE state_hash = ?").bind(await sha256(state)).first();
	if (!saved || saved.expires_at < Date.now()) {
		return new Response("This sign-in ran out or was already used. Go back to Müllbot and sign in again.", { status: 400 });
	}
	await env.DB.prepare("DELETE FROM mcp_states WHERE state_hash = ?").bind(saved.state_hash).run();
	const back = (result) => Response.redirect(saved.return_to.split("#")[0] + "#mcp=" + result, 302);
	const details = JSON.parse(await unseal(env, saved.details));
	// RFC 9207: the answer has to come from the authorization server that the sign-in started at.
	const iss = address.searchParams.get("iss");
	if ((iss !== null && iss !== details.issuer) || (iss === null && details.issParameter)) {
		return back("failed");
	}
	const code = address.searchParams.get("code");
	if (!code) {
		return back(address.searchParams.get("error") === "access_denied" ? "declined" : "failed");
	}
	const tokens = await askToken(details, { grant_type: "authorization_code", code, redirect_uri: details.redirect, code_verifier: saved.verifier });
	if (!tokens) {
		return back("failed");
	}
	const server = await env.DB.prepare("SELECT * FROM mcp_servers WHERE id = ?").bind(saved.server_id).first();
	if (!server) {
		return back("failed");
	}
	const secret = await seal(env, JSON.stringify({ ...tokens, details }));
	await env.DB.prepare("UPDATE mcp_servers SET auth = 'oauth', secret = ? WHERE id = ?").bind(secret, server.id).run();
	const shown = await refreshTools(env, { ...server, auth: "oauth", secret });
	return back(shown.status === "ready" ? "connected" : "failed");
}

// Returns { access_token, refresh_token, expires_at } or null.
async function askToken(details, fields) {
	const { client } = details;
	const headers = { "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json" };
	const body = new URLSearchParams({ ...fields, resource: details.resource, client_id: client.client_id });
	if (client.client_secret && client.method === "client_secret_basic") {
		headers["Authorization"] = "Basic " + btoa(encodeURIComponent(client.client_id) + ":" + encodeURIComponent(client.client_secret));
	} else if (client.client_secret) {
		body.set("client_secret", client.client_secret);
	}
	try {
		const reply = await fetch(details.tokenEndpoint, { method: "POST", headers, body, signal: AbortSignal.timeout(MCP_TIMEOUT) });
		const tokens = await reply.json().catch(() => null);
		if (!reply.ok || !tokens?.access_token) {
			return null;
		}
		return {
			access_token: tokens.access_token,
			refresh_token: tokens.refresh_token ?? fields.refresh_token,
			expires_at: tokens.expires_in ? Date.now() + Number(tokens.expires_in) * 1000 : null,
		};
	} catch {
		return null;
	}
}

// Uses the refresh token when the access token has run out, or is about to.
async function freshToken(env, server, secret) {
	if (!secret.expires_at || secret.expires_at > Date.now() + 60000) {
		return secret;
	}
	const tokens = secret.refresh_token && await askToken(secret.details, { grant_type: "refresh_token", refresh_token: secret.refresh_token });
	if (!tokens) {
		throw new SignInNeeded();
	}
	const renewed = { ...tokens, details: secret.details };
	await env.DB.prepare("UPDATE mcp_servers SET secret = ? WHERE id = ?").bind(await seal(env, JSON.stringify(renewed)), server.id).run();
	return renewed;
}

async function challengeOf(verifier) {
	const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
	return btoa(String.fromCharCode(...hash)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function sealKeyOrFail(env) {
	if ((env.TOKEN_KEY ?? "").trim().length < 32) {
		throw problem(500, "TOKEN_KEY is missing in the Worker, or shorter than 32 characters, so connectors can't keep their tokens.");
	}
}

// Encrypts a token with AES-GCM and a key made from TOKEN_KEY. The result is the IV and the ciphertext, in base64.
async function tokenKey(env) {
	const raw = await crypto.subtle.digest("SHA-256", new TextEncoder().encode((env.TOKEN_KEY ?? "").trim()));
	return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

async function seal(env, text) {
	const iv = crypto.getRandomValues(new Uint8Array(12));
	const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await tokenKey(env), new TextEncoder().encode(text)));
	let letters = "";
	for (const byte of [...iv, ...sealed]) {
		letters += String.fromCharCode(byte);
	}
	return btoa(letters);
}

async function unseal(env, text) {
	const bytes = Uint8Array.from(atob(text), (letter) => letter.charCodeAt(0));
	try {
		return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.slice(0, 12) }, await tokenKey(env), bytes.slice(12)));
	} catch {
		throw problem(500, "A connector's token can't be decrypted. TOKEN_KEY may have changed, so sign in to it again.");
	}
}

// The pages show what's in "worker" as it is.
function problem(status, text) {
	return Response.json({ worker: text }, { status });
}

// Takes equally long wherever the first difference is, so nobody can guess it letter by letter.
async function same(a, b) {
	const [x, y] = await Promise.all([a, b].map(async (text) =>
		new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)))));
	return x.reduce((difference, byte, i) => difference | (byte ^ y[i]), 0) === 0;
}

// Experimental builds. The Worker's page sets a cookie once its password is entered, and then the Worker
// serves any branch's site/ folder, read from the repository, under /build/<branch>/. The cookie is
// HttpOnly and only sent to the Worker's own address, so the password is never in an address.

// Returns null when it's the page's password, and otherwise the answer that says what's wrong.
async function checkPagePassword(sent, env) {
	const password = (env.DAVEED_PASSWORD ?? "").trim();
	if (!password) {
		return problem(500, "DAVEED_PASSWORD is missing in the Worker.");
	}
	if (password.length < SHORTEST_PAGE_PASSWORD) {
		return problem(500, `DAVEED_PASSWORD is shorter than ${SHORTEST_PAGE_PASSWORD} characters, so the Worker doesn't accept it.`);
	}
	return await same(sent, password) ? null : problem(401, "The Worker doesn't accept this password.");
}

async function openBuilds(request, env) {
	const refused = await checkPagePassword((request.headers.get("Authorization") ?? "").replace(/^Bearer /, "").trim(), env);
	if (refused) {
		return refused;
	}
	const until = Date.now() + BUILD_DAYS * 86400000;
	const reply = Response.json({ ok: true });
	reply.headers.set("Set-Cookie", `${BUILD_COOKIE}=${until}.${await signBuild(until, env)}; Path=/; Max-Age=${BUILD_DAYS * 86400}; HttpOnly; Secure; SameSite=Strict`);
	return reply;
}

// The cookie holds when it runs out and a signature made with the page's password, so a new password ends it.
async function signBuild(until, env) {
	const key = await crypto.subtle.importKey("raw", new TextEncoder().encode((env.DAVEED_PASSWORD ?? "").trim()),
		{ name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
	return toHex(new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode("build:" + until))));
}

async function buildIsOpen(request, env) {
	if ((env.DAVEED_PASSWORD ?? "").trim().length < SHORTEST_PAGE_PASSWORD) {
		return false;
	}
	const cookie = (request.headers.get("Cookie") ?? "").split(";").map((part) => part.trim())
		.find((part) => part.startsWith(BUILD_COOKIE + "="));
	const [until, signature] = (cookie?.slice(BUILD_COOKIE.length + 1) ?? "").split(".");
	if (!/^\d+$/.test(until ?? "") || Number(until) < Date.now() || !signature) {
		return false;
	}
	return same(signature, await signBuild(Number(until), env));
}

const TYPES = {
	html: "text/html; charset=utf-8", js: "text/javascript; charset=utf-8", css: "text/css; charset=utf-8",
	json: "application/json", svg: "image/svg+xml", png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg",
	webp: "image/webp", gif: "image/gif", ico: "image/x-icon", txt: "text/plain; charset=utf-8", md: "text/markdown; charset=utf-8",
	woff2: "font/woff2", mp3: "audio/mpeg",
};

async function serveBuild(request, env) {
	const url = new URL(request.url);
	const [, , encoded = "", ...rest] = url.pathname.split("/");
	let branch = "";
	try {
		branch = decodeURIComponent(encoded);
	} catch {}
	if (!/^[A-Za-z0-9._\/-]{1,200}$/.test(branch) || branch.split("/").some((part) => ["", ".", ".."].includes(part))) {
		return new Response("That isn't the name of a branch.", { status: 400 });
	}
	if (!rest.length) {
		return Response.redirect(url.origin + "/build/" + encodeURIComponent(branch) + "/", 302);
	}
	if (!await buildIsOpen(request, env)) {
		return Response.redirect(url.origin + "/?branch=" + encodeURIComponent(branch), 302);
	}
	const file = rest.join("/") || "index.html";
	if (file.split("/").some((part) => ["", ".", ".."].includes(part))) {
		return new Response("That isn't the path of a file.", { status: 400 });
	}
	const token = (env.GITHUB_TOKEN ?? "").trim();
	if (!token) {
		return new Response("GITHUB_TOKEN is missing in the Worker, so it can't read the branch.", { status: 500 });
	}
	const reply = await fetch(`${REPOSITORY}/contents/site/${encodePath(file)}?ref=${encodeURIComponent(branch)}`, {
		headers: { "Authorization": "Bearer " + token, "Accept": "application/vnd.github.raw", "User-Agent": "muellbot" },
	});
	if (reply.status === 404) {
		return new Response(`The branch ${branch} has no site/${file}.`, { status: 404 });
	}
	if (!reply.ok) {
		return new Response(`GitHub sent back error ${reply.status} for site/${file} on ${branch}.`, { status: 502 });
	}
	return new Response(reply.body, { headers: {
		...PAGE_HEADERS,
		"Content-Type": TYPES[file.split(".").pop().toLowerCase()] ?? "application/octet-stream",
	} });
}

// The Worker's own page. Its password opens the experimental builds, and the list is every branch of the
// repository, asked from GitHub each time the page opens. It starts on dev, or with "?branch=ui" at the end
// of the address on that branch. Only main is published on GitHub Pages.
const WORKER_PAGE = `<!DOCTYPE html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Müllbot builds</title>
<style>
	body { font: 18px/1.5 system-ui, sans-serif; max-width: 460px; margin: 40px auto; padding: 0 16px; }
	label { display: block; margin-top: 12px; }
	input, select, button { box-sizing: border-box; width: 100%; font: inherit; padding: 12px; }
	button { margin-top: 24px; }
	#message { color: #b00020; }
</style>
<h1>Müllbot</h1>
<form id="form">
	<div id="passwordPart">
		<input type="text" name="username" value="muellbot-builds" autocomplete="username" hidden>
		<label for="password">Password</label>
		<input id="password" type="password" autocomplete="current-password" autofocus>
	</div>
	<label for="branch">Branch</label>
	<select id="branch"><option>dev</option><option>main</option></select>
	<button>Open</button>
</form>
<p id="message" role="alert"></p>
<script>
	const get = (id) => document.getElementById(id);
	const first = new URLSearchParams(location.search).get("branch") || "dev";
	let open = false;
	fetch("/build/status").then((reply) => reply.json()).then((answer) => {
		open = answer.open;
		get("passwordPart").hidden = open;
	}).catch(() => {});
	// If GitHub doesn't answer, the list stays at dev and main.
	fetch("${REPOSITORY}/branches?per_page=100").then((reply) => reply.json()).then((branches) => {
		const found = branches.map(({ name }) => name).filter((name) => name !== "gh-pages");
		get("branch").replaceChildren(...[...new Set([first, ...found])].sort().map((name) => new Option(name)));
		get("branch").value = first;
	}).catch(() => {});
	get("form").addEventListener("submit", async (event) => {
		event.preventDefault();
		get("message").textContent = "";
		if (!open) {
			const password = get("password").value.trim();
			if (!password) {
				get("message").textContent = "Type the password first.";
				return;
			}
			let reply;
			try {
				reply = await fetch("/build/login", { method: "POST", headers: { "Authorization": "Bearer " + password } });
			} catch {
				get("message").textContent = "That didn't work. Try again.";
				return;
			}
			if (!reply.ok) {
				get("message").textContent = (await reply.json().catch(() => ({}))).worker ?? "That didn't work. Try again.";
				return;
			}
		}
		location.href = "/build/" + encodeURIComponent(get("branch").value) + "/";
	});
</script>
</html>`;
