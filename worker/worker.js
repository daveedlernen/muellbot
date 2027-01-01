// A Cloudflare Worker with the login page. It also passes LLM requests on to OpenRouter, and reads
// and edits this repository on GitHub, so the key and the token never reach the browser.
//
// These are secrets in the Worker's settings. They never go in this file:
//   DAVEED_PASSWORD   the login password, at least 10 characters
//   LLM_KEY           an OpenRouter key. The login works without it
//   GITHUB_TOKEN      a fine-grained GitHub token for this repository only, with Contents set to
//                     read and write. Everything but editing works without it

const OPENROUTER = "https://openrouter.ai/api/v1";
const PAGES = "https://daveedlernen.github.io";
const SITE = PAGES + "/muellbot/";
// Everything that's published, with a folder for each branch.
const PUBLISHED = "https://api.github.com/repos/daveedlernen/muellbot/git/trees/gh-pages?recursive=1";
// What the page can ask OpenRouter for: replies, speech to text and text to speech.
const PASSED_ON = ["/chat/completions", "/audio/transcriptions", "/audio/speech"];
const SHORTEST_PASSWORD = 10;
const REPOSITORY = "https://api.github.com/repos/daveedlernen/muellbot";
// Every edit goes to this branch. When it doesn't exist, the first edit creates it from START_BRANCH.
const EDIT_BRANCH = "muellbot-edits";
const START_BRANCH = "dev";

export default {
	async fetch(request, env) {
		const { pathname } = new URL(request.url);
		if (pathname === "/" && request.method === "GET") {
			return new Response(LOGIN_PAGE, { headers: {
				"Content-Type": "text/html; charset=utf-8",
				"Referrer-Policy": "no-referrer",
				"X-Frame-Options": "DENY",
			} });
		}

		const reply = request.method === "OPTIONS" ? new Response(null, { status: 204 }) : await answer(pathname, request, env);
		// Browsers only let a branch's page read the answer when this names the site it's on.
		if (request.headers.get("Origin") === PAGES) {
			reply.headers.set("Access-Control-Allow-Origin", PAGES);
			reply.headers.set("Access-Control-Allow-Headers", "Authorization, Content-Type");
			reply.headers.set("Access-Control-Max-Age", "86400");
		}
		reply.headers.set("Vary", "Origin");
		return reply;
	},
};

async function answer(pathname, request, env) {
	const refused = await checkPassword((request.headers.get("Authorization") ?? "").replace(/^Bearer /, ""), env);
	if (refused) {
		return refused;
	}
	if (pathname === "/login" && request.method === "GET") {
		return Response.json({ ok: true });
	}
	if (PASSED_ON.includes(pathname) && request.method === "POST") {
		return askOpenRouter(pathname, request, env);
	}
	if (pathname === "/key" && request.method === "GET") {
		return showUsage(env);
	}
	const tool = { "GET /files": listFiles, "GET /file": readFile, "POST /edit": editFile }[request.method + " " + pathname];
	if (tool) {
		try {
			return Response.json(await tool(request, env));
		} catch (error) {
			// What askGitHub throws is already an answer.
			if (error instanceof Response) {
				return error;
			}
			throw error;
		}
	}
	return problem(404, "The Worker doesn't know this request.");
}

// Returns null when the password is right, and otherwise the answer that says what's wrong.
async function checkPassword(sent, env) {
	const password = (env.DAVEED_PASSWORD ?? "").trim();
	if (!password) {
		return problem(500, "DAVEED_PASSWORD is missing in the Worker.");
	}
	if (password.length < SHORTEST_PASSWORD) {
		return problem(500, `DAVEED_PASSWORD is shorter than ${SHORTEST_PASSWORD} characters, so the Worker doesn't accept it.`);
	}
	return await same(sent, password) ? null : problem(401, "The Worker doesn't accept this password.");
}

async function askOpenRouter(pathname, request, env) {
	const key = (env.LLM_KEY ?? "").trim();
	if (!key) {
		return problem(500, "LLM_KEY is missing in the Worker.");
	}
	// A recording comes as a form, and its Content-Type says where the parts begin.
	const type = request.headers.get("Content-Type") ?? "application/json";
	const sent = await request.arrayBuffer();
	const reply = await fetch(OPENROUTER + pathname, {
		method: "POST",
		headers: { "Authorization": "Bearer " + key, "Content-Type": type },
		body: sent,
	});
	if (reply.status === 401) {
		return problem(502, "OpenRouter doesn't accept LLM_KEY.");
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
			return "LLM_KEY has reached its spending limit.";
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

// What the key has spent, in dollars. "limit" is null when the key has none.
async function showUsage(env) {
	const key = (env.LLM_KEY ?? "").trim();
	if (!key) {
		return problem(500, "LLM_KEY is missing in the Worker.");
	}
	const reply = await fetch(OPENROUTER + "/key", { headers: { "Authorization": "Bearer " + key } });
	if (reply.status === 401) {
		return problem(502, "OpenRouter doesn't accept LLM_KEY.");
	}
	if (!reply.ok) {
		return problem(502, `OpenRouter sent back error ${reply.status} for the usage.`);
	}
	const { data } = await reply.json();
	// Only these, because the answer has more about the key.
	const { limit, limit_remaining, limit_reset, usage, usage_daily, usage_weekly, usage_monthly } = data;
	return Response.json({ limit, limit_remaining, limit_reset, usage, usage_daily, usage_weekly, usage_monthly });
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

// The branch list is every branch with a published page, asked from GitHub each time the page opens.
const LOGIN_PAGE = `<!DOCTYPE html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Müllbot login</title>
<style>
	body { font: 18px/1.5 system-ui, sans-serif; max-width: 460px; margin: 40px auto; padding: 0 16px; }
	label { display: block; margin-top: 12px; }
	input, select, button { box-sizing: border-box; width: 100%; font: inherit; padding: 12px; }
	button { margin-top: 24px; }
	#message { color: #b00020; }
</style>
<h1>Müllbot</h1>
<form id="form">
	<input type="text" name="username" value="muellbot" autocomplete="username" hidden>
	<label for="password">Password</label>
	<input id="password" type="password" autocomplete="current-password" required autofocus>
	<label for="branch">Branch</label>
	<select id="branch"><option>dev</option><option>main</option></select>
	<button>Continue</button>
</form>
<p id="message" role="alert"></p>
<script>
	const get = (id) => document.getElementById(id);
	// If GitHub doesn't answer, the list stays at dev and main.
	fetch("${PUBLISHED}").then((reply) => reply.json()).then(({ tree }) => {
		const branches = tree.map((file) => file.path).filter((path) => path.endsWith("/index.html"))
			.map((path) => path.slice(0, -"/index.html".length));
		if (!branches.length) {
			return;
		}
		const chosen = get("branch").value;
		get("branch").replaceChildren(...branches.sort().map((name) => new Option(name)));
		if (branches.includes(chosen)) {
			get("branch").value = chosen;
		}
	}).catch(() => {});
	get("form").addEventListener("submit", async (event) => {
		event.preventDefault();
		const password = get("password").value.trim();
		get("message").textContent = "";
		let reply;
		try {
			reply = await (await fetch("/login", { headers: { "Authorization": "Bearer " + password } })).json();
		} catch {
			get("message").textContent = "That didn't work. Try again.";
			return;
		}
		if (!reply.ok) {
			get("message").textContent = reply.worker;
			return;
		}
		location.href = "${SITE}" + get("branch").value.split("/").map(encodeURIComponent).join("/")
			+ "/#password=" + encodeURIComponent(password);
	});
</script>
</html>`;
