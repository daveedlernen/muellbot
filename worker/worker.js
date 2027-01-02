// A Cloudflare Worker for Müllbot. It keeps the accounts, their saved prompts and their documents in a D1 database,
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

	if (pathname === "/docs" || pathname.startsWith("/docs/")) {
		return documents(pathname, request, env, user);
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

// Documents. Each account keeps text files in D1, and a chat with Use documents on can list, search and read
// them with the tools below. The page runs the tools by asking /docs/call.

// A D1 row can hold 2 MB, and a document's text is kept in one row.
const LARGEST_DOCUMENT = 1000000;
const MOST_DOCUMENTS = 200;
// How much of a document one read_document gives the model, in characters. It asks again for the rest.
const READ_PART = 40000;
// How many places search_documents gives back, and how much text around each.
const MOST_MATCHES = 12;
const AROUND = 300;

const DOC_TOOLS = [
	{
		label: "Looking at your documents",
		tool: docTool("list_documents", "Lists the documents the user added to their Müllbot account, with each one's id, name and size.", {}),
	},
	{
		label: "Searching your documents",
		tool: docTool("search_documents", "Searches the text of the user's documents for words and gives back the places that have them, "
			+ "with the document's id and name. Use it to find what to read.", {
			query: { type: "string", description: "The words to look for. A place matches when it has all of them, in any case" },
		}),
	},
	{
		label: "Reading a document",
		tool: docTool("read_document", `Gives back the text of one of the user's documents, ${READ_PART} characters at a time.`, {
			id: { type: "string", description: "The document's id, from list_documents or search_documents" },
			start: { type: "integer", description: "Where to start, in characters. 0 is the beginning, and the answer says where the next part starts" },
		}, ["id"]),
	},
];

function docTool(name, description, properties, required = Object.keys(properties)) {
	return { type: "function", function: { name, description, parameters: { type: "object", properties, required } } };
}

async function documents(pathname, request, env, user) {
	const route = request.method + " " + pathname;
	if (route === "GET /docs") {
		const { results } = await env.DB.prepare("SELECT id, name, size, updated_at FROM documents WHERE user_id = ? ORDER BY name")
			.bind(user.id).all();
		return Response.json({ documents: results });
	}
	if (route === "GET /docs/tools") {
		return Response.json({ tools: DOC_TOOLS });
	}
	if (route === "POST /docs/call") {
		const { name, arguments: input } = await readJson(request);
		return Response.json({ result: await useDocTool(env, user, name, input && typeof input === "object" ? input : {}) });
	}
	const id = pathname.match(/^\/docs\/([A-Za-z0-9-]{1,64})$/)?.[1];
	if (id && request.method === "PUT") {
		const { name, text } = await readJson(request);
		if (typeof name !== "string" || !name.trim() || name.length > 200 || typeof text !== "string") {
			return problem(400, "A document needs a name of up to 200 characters, and its text.");
		}
		const size = new TextEncoder().encode(text).length;
		if (size > LARGEST_DOCUMENT) {
			return problem(413, `${name} is bigger than ${LARGEST_DOCUMENT / 1000000} MB, so it can't be added.`);
		}
		const { count } = await env.DB.prepare("SELECT COUNT(*) AS count FROM documents WHERE user_id = ? AND id != ?").bind(user.id, id).first();
		if (count >= MOST_DOCUMENTS) {
			return problem(400, `An account can have ${MOST_DOCUMENTS} documents. Delete one first.`);
		}
		await env.DB.prepare("INSERT INTO documents (id, user_id, name, text, size, updated_at) VALUES (?, ?, ?, ?, ?, ?) "
			+ "ON CONFLICT (user_id, id) DO UPDATE SET name = excluded.name, text = excluded.text, size = excluded.size, updated_at = excluded.updated_at")
			.bind(id, user.id, name.trim(), text, size, Date.now()).run();
		return Response.json({ ok: true });
	}
	if (id && request.method === "DELETE") {
		await env.DB.prepare("DELETE FROM documents WHERE user_id = ? AND id = ?").bind(user.id, id).run();
		return Response.json({ ok: true });
	}
	return problem(404, "The Worker doesn't know this request.");
}

// Returns the text the model gets. A mistake is said in that text too, so the model can try again.
async function useDocTool(env, user, name, input) {
	if (name === "list_documents") {
		const { results } = await env.DB.prepare("SELECT id, name, size FROM documents WHERE user_id = ? ORDER BY name").bind(user.id).all();
		return results.length ? results.map(({ id, name, size }) => `${id}  ${name}  (${size.toLocaleString("en-US")} bytes)`).join("\n")
			: "The user hasn't added any documents yet. They can add them on their account page.";
	}
	if (name === "search_documents") {
		const words = String(input.query ?? "").toLowerCase().split(/\s+/).filter(Boolean);
		if (!words.length) {
			return "Give the words to look for in query.";
		}
		const { results } = await env.DB.prepare("SELECT id, name, text FROM documents WHERE user_id = ?").bind(user.id).all();
		const found = [];
		for (const document of results) {
			const lower = document.text.toLowerCase();
			let from = 0;
			// Each place where the first word is, with the other words within AROUND characters of it.
			while (found.length < MOST_MATCHES) {
				const at = lower.indexOf(words[0], from);
				if (at === -1) {
					break;
				}
				const start = Math.max(0, at - AROUND);
				const end = Math.min(lower.length, at + words[0].length + AROUND);
				if (words.every((word) => lower.slice(start, end).includes(word))) {
					found.push(`[${document.id}  ${document.name}, at character ${start}]\n${document.text.slice(start, end)}`);
					from = end;
				} else {
					from = at + words[0].length;
				}
			}
		}
		return found.length ? found.join("\n\n") : `None of the documents has ${words.join(" and ")} close together. Try fewer or other words.`;
	}
	if (name === "read_document") {
		const document = typeof input.id === "string"
			&& await env.DB.prepare("SELECT name, text FROM documents WHERE user_id = ? AND id = ?").bind(user.id, input.id.trim()).first();
		if (!document) {
			return "There's no document with that id. list_documents gives the ids.";
		}
		const start = Math.max(0, Math.floor(Number(input.start) || 0));
		const part = document.text.slice(start, start + READ_PART);
		const next = start + part.length;
		return `${document.name}, characters ${start} to ${next} of ${document.text.length}:\n\n${part}`
			+ (next < document.text.length ? `\n\n[The document goes on. Read on with start ${next}.]` : "");
	}
	return `There's no tool ${name}.`;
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
