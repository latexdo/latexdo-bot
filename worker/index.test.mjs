import { createHmac, createVerify, generateKeyPairSync } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import worker, { appJwt } from "./index.js";

const keys = generateKeyPairSync("rsa", { modulusLength: 2048 });
const pem = (type) => keys.privateKey.export({ type, format: "pem" });
const env = {
  WEBHOOK_SECRET: "secret",
  LATEXDO_BOT_PRIVATE_KEY: pem("pkcs1"),
  GITHUB_CLIENT_ID: "client",
  TARGET_REPOSITORY: "latexdo/latexdo-desktop",
  BOT_REPOSITORY: "latexdo/latexdo-bot",
};
const opened = {
  action: "opened",
  repository: { full_name: env.TARGET_REPOSITORY },
  installation: { id: 5 },
  issue: { number: 7, user: { login: "omar" } },
};

function send(event, { secret = "secret", name = "issues", headers = {} } = {}) {
  const body = JSON.stringify(event);
  return worker.fetch(
    new Request("https://bot.test/", {
      method: "POST",
      body,
      headers: {
        "content-length": String(Buffer.byteLength(body)),
        "x-github-event": name,
        "x-hub-signature-256": `sha256=${createHmac("sha256", secret).update(body).digest("hex")}`,
        ...headers,
      },
    }),
    env,
  );
}

function stubGithub(permission = "admin", dispatchStatus = 204) {
  const fetcher = vi.fn(async (url, { body }) => {
    if (url.endsWith("/access_tokens"))
      return Response.json({ token: `token-${JSON.parse(body).repositories[0]}` });
    if (url.endsWith("/permission")) return Response.json({ permission });
    return new Response(null, { status: dispatchStatus });
  });
  vi.stubGlobal("fetch", fetcher);
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
  return fetcher;
}
const dispatches = (fetcher) =>
  fetcher.mock.calls.filter(([url]) => url.endsWith("/dispatches"));

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("webhook", () => {
  it("starts the triage in the bot repository, with a token for it alone", async () => {
    const fetcher = stubGithub();
    expect((await send(opened)).status).toBe(202);
    const [[url, request]] = dispatches(fetcher);
    expect(url).toBe("https://api.github.com/repos/latexdo/latexdo-bot/dispatches");
    expect(request.headers.authorization).toBe("Bearer token-latexdo-bot");
    expect(JSON.parse(request.body)).toEqual({
      event_type: "triage-issue",
      client_payload: { issue: 7 },
    });
  });

  it.each([
    ["a wrong signature", opened, { secret: "guess" }, 401],
    ["no signature", opened, { headers: { "x-hub-signature-256": "" } }, 401],
    ["a huge body", opened, { headers: { "content-length": "9999999" } }, 413],
    ["another event", opened, { name: "ping" }, 200],
    ["another action", { ...opened, action: "closed" }, {}, 200],
    ["another repository", { ...opened, repository: { full_name: "x/y" } }, {}, 200],
  ])("does not call GitHub for %s", async (_name, event, options, status) => {
    const fetcher = stubGithub();
    expect((await send(event, options)).status).toBe(status);
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("does not start for an author without write access", async () => {
    const fetcher = stubGithub("read");
    expect((await send(opened)).status).toBe(200);
    expect(dispatches(fetcher)).toEqual([]);
  });

  it("answers 500 when GitHub fails, so the delivery can be resent", async () => {
    stubGithub("admin", 404);
    expect((await send(opened)).status).toBe(500);
  });

  it("refuses other methods", async () => {
    const response = await worker.fetch(new Request("https://bot.test/"), env);
    expect(response.status).toBe(405);
  });
});

it.each(["pkcs1", "pkcs8"])("signs a valid App JWT with a %s key", async (type) => {
  const [head, claims, signature] = (await appJwt("client", pem(type), 1e12)).split(
    ".",
  );
  expect(JSON.parse(Buffer.from(claims, "base64url"))).toEqual({
    iat: 999_999_940,
    exp: 1_000_000_300,
    iss: "client",
  });
  expect(
    createVerify("RSA-SHA256")
      .update(`${head}.${claims}`)
      .verify(keys.publicKey, signature, "base64url"),
  ).toBe(true);
});
