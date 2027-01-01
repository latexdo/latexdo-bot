/*
 * The doorbell: GitHub calls this Worker for each issue event, and it starts
 * the triage workflow in latexdo-bot. It never reads or answers the issue.
 */
const api = "https://api.github.com";
const maxBody = 1_000_000;
const encoder = new TextEncoder();

const reply = (status, message) => new Response(`${message}\n`, { status });

function base64url(data) {
  const bytes = typeof data === "string" ? encoder.encode(data) : new Uint8Array(data);
  return btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
}

/** True when GitHub signed this exact body with our webhook secret. */
export async function isSigned(body, header, secret) {
  const hex = /^sha256=([0-9a-f]{64})$/.exec(header ?? "")?.[1];
  if (!hex || !secret) return false;
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const signature = Uint8Array.from(hex.match(/../g), (pair) => parseInt(pair, 16));
  return crypto.subtle.verify("HMAC", key, signature, body);
}

function der(tag, content) {
  const size = content.length;
  const length =
    size < 128 ? [size] : size < 256 ? [0x81, size] : [0x82, size >> 8, size & 255];
  return Uint8Array.from([tag, ...length, ...content]);
}

/** GitHub's key files are PKCS#1; Web Crypto only imports PKCS#8. */
function pkcs8(pem) {
  const bytes = Uint8Array.from(
    atob(pem.replace(/-----[^-]+-----|\s/g, "")),
    (character) => character.charCodeAt(0),
  );
  if (!pem.includes("BEGIN RSA PRIVATE KEY")) return bytes;
  const rsaAlgorithm = [
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
    0x00,
  ];
  return der(0x30, [0x02, 0x01, 0x00, ...rsaAlgorithm, ...der(0x04, bytes)]);
}

/** A short-lived proof that we are the GitHub App. */
export async function appJwt(clientId, pem, now = Date.now()) {
  const seconds = Math.floor(now / 1000);
  const algorithm = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
  const key = await crypto.subtle.importKey("pkcs8", pkcs8(pem), algorithm, false, [
    "sign",
  ]);
  const claims = { iat: seconds - 60, exp: seconds + 300, iss: clientId };
  const content = `${base64url('{"alg":"RS256","typ":"JWT"}')}.${base64url(JSON.stringify(claims))}`;
  const signature = await crypto.subtle.sign(
    algorithm.name,
    key,
    encoder.encode(content),
  );
  return `${content}.${base64url(signature)}`;
}

async function github(method, route, token, body) {
  const response = await fetch(`${api}${route}`, {
    method,
    headers: {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${token}`,
      "user-agent": "latexdo-bot",
      ...(body ? { "content-type": "application/json" } : {}),
    },
    body: body && JSON.stringify(body),
    signal: AbortSignal.timeout(8_000),
  });
  if (!response.ok) {
    await response.body?.cancel();
    throw new Error(`GitHub ${method} ${route} answered ${response.status}`);
  }
  return response.status === 204 ? null : response.json();
}

async function handle(request, env) {
  if (request.method !== "POST") return reply(405, "Only GitHub webhooks here.");
  if (!(Number(request.headers.get("content-length")) <= maxBody))
    return reply(413, "Too large.");
  const body = await request.arrayBuffer();
  const signature = request.headers.get("x-hub-signature-256");
  if (!(await isSigned(body, signature, env.WEBHOOK_SECRET)))
    return reply(401, "Bad signature.");

  if (request.headers.get("x-github-event") !== "issues") return reply(200, "Ignored.");
  const event = JSON.parse(new TextDecoder().decode(body));
  if (
    !["opened", "reopened"].includes(event.action) ||
    event.repository?.full_name !== env.TARGET_REPOSITORY
  )
    return reply(200, "Ignored.");

  const jwt = await appJwt(env.GITHUB_CLIENT_ID, env.LATEXDO_BOT_PRIVATE_KEY);
  // Each token reaches one repository, with only what that call needs.
  const tokenFor = async (repository, permissions) =>
    (
      await github(
        "POST",
        `/app/installations/${event.installation.id}/access_tokens`,
        jwt,
        { repositories: [repository.split("/")[1]], permissions },
      )
    ).token;

  // Strangers must not be able to start runs: the repository is public.
  const author = encodeURIComponent(event.issue.user.login);
  const access = await github(
    "GET",
    `/repos/${env.TARGET_REPOSITORY}/collaborators/${author}/permission`,
    await tokenFor(env.TARGET_REPOSITORY, { metadata: "read" }),
  );
  if (!["admin", "maintain", "write"].includes(access.permission))
    return reply(200, "Ignored: the author has no write access.");

  await github(
    "POST",
    `/repos/${env.BOT_REPOSITORY}/dispatches`,
    await tokenFor(env.BOT_REPOSITORY, { contents: "write" }),
    { event_type: "triage-issue", client_payload: { issue: event.issue.number } },
  );
  console.log(JSON.stringify({ message: "triage started", issue: event.issue.number }));
  return reply(202, `Triage of #${event.issue.number} started.`);
}

export default {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (error) {
      // A 500 shows as failed in the App's deliveries, where it can be resent.
      console.error(
        JSON.stringify({ message: "webhook failed", error: error.message }),
      );
      return reply(500, "Could not start the triage.");
    }
  },
};
