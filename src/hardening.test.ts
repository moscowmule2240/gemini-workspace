import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { loadConfig } from "./config.js";
import { createServer } from "./server.js";

// Hardening for exposing the server through a public tunnel: these tests drive the real HTTP
// server end to end (OAuth registration, owner approval, token exchange, MCP over HTTP).

const OWNER_TOKEN = "hardening-test-owner-token-0123456789";
const PUBLIC_BASE_URL = "http://127.0.0.1:7676";
const REDIRECT_URI = "https://gemini.google.com/callback";

interface Harness {
  baseUrl: string;
  root: string;
  close(): Promise<void>;
}

const DYNAMIC_OAUTH = { allowedRedirectUris: [REDIRECT_URI], dynamicRegistration: true };
const STATIC_CLIENT_ID = "gemini-static-client";
const STATIC_CLIENT_SECRET = "hardening-static-client-secret-0123456789abcdef";
const STATIC_OAUTH = { allowedRedirectUris: [REDIRECT_URI], staticClient: { clientId: STATIC_CLIENT_ID } };

async function startHarness(
  t: TestContext,
  config: Record<string, unknown>,
  env: Record<string, string> = {},
  reuseRoot?: string,
): Promise<Harness> {
  const root = reuseRoot ?? await mkdtemp(join(tmpdir(), "gemini-workspace-hardening-"));
  const previousOwnerToken = process.env.GEMINI_WORKSPACE_OAUTH_OWNER_TOKEN;
  process.env.GEMINI_WORKSPACE_OAUTH_OWNER_TOKEN = OWNER_TOKEN;
  // Registered before anything can throw, so a server that refuses to start still cleans up.
  t.after(async () => {
    if (previousOwnerToken === undefined) delete process.env.GEMINI_WORKSPACE_OAUTH_OWNER_TOKEN;
    else process.env.GEMINI_WORKSPACE_OAUTH_OWNER_TOKEN = previousOwnerToken;
    if (!reuseRoot) await rm(root, { recursive: true, force: true });
  });

  const configDir = join(root, "config");
  const workspace = join(root, "workspace");
  await mkdir(configDir, { recursive: true });
  await mkdir(workspace, { recursive: true });
  await writeFile(
    join(configDir, "config.jsonc"),
    JSON.stringify({
      configVersion: 1,
      server: { host: "127.0.0.1", port: 7676, publicBaseUrl: PUBLIC_BASE_URL },
      storage: { stateDir: join(root, "state") },
      agy: { workspace },
      logging: { level: "silent", requests: false, toolCalls: false },
      oauth: DYNAMIC_OAUTH,
      ...config,
    }),
  );

  const server = await createServer(
    loadConfig({ GEMINI_WORKSPACE_CONFIG_DIR: configDir, GEMINI_WORKSPACE_OAUTH_OWNER_TOKEN: OWNER_TOKEN, ...env }),
  );
  const http = server.app.listen(0, "127.0.0.1");
  await new Promise<void>((resolve) => http.once("listening", () => resolve()));
  const { port } = http.address() as AddressInfo;

  let closed: Promise<void> | undefined;
  const close = () => {
    closed ??= (async () => {
      await new Promise<void>((resolve) => http.close(() => resolve()));
      await server.close();
    })();
    return closed;
  };
  t.after(close);

  return { baseUrl: `http://127.0.0.1:${port}`, root, close };
}

async function registerClient(h: Harness): Promise<string> {
  const res = await fetch(`${h.baseUrl}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      client_name: "hardening-test",
      redirect_uris: [REDIRECT_URI],
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    }),
  });
  assert.equal(res.status, 201, await res.clone().text());
  return ((await res.json()) as { client_id: string }).client_id;
}

async function postAuthorize(
  h: Harness,
  clientId: string,
  ownerToken: string,
  challenge: string,
  redirectUri = REDIRECT_URI,
): Promise<Response> {
  return fetch(`${h.baseUrl}/authorize`, {
    method: "POST",
    redirect: "manual",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      response_type: "code",
      client_id: clientId,
      redirect_uri: redirectUri,
      code_challenge: challenge,
      code_challenge_method: "S256",
      resource: `${PUBLIC_BASE_URL}/mcp`,
      scope: "gemini-workspace",
      owner_token: ownerToken,
    }),
  });
}

async function obtainAccessToken(h: Harness): Promise<string> {
  const clientId = await registerClient(h);
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");

  const authorized = await postAuthorize(h, clientId, OWNER_TOKEN, challenge);
  assert.equal(authorized.status, 302, await authorized.clone().text());
  const code = new URL(authorized.headers.get("location")!).searchParams.get("code")!;

  const token = await fetch(`${h.baseUrl}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      code_verifier: verifier,
      client_id: clientId,
      redirect_uri: REDIRECT_URI,
      resource: `${PUBLIC_BASE_URL}/mcp`,
    }),
  });
  assert.equal(token.status, 200, await token.clone().text());
  return ((await token.json()) as { access_token: string }).access_token;
}

async function connectMcp(t: TestContext, h: Harness): Promise<Client> {
  const accessToken = await obtainAccessToken(h);
  const client = new Client({ name: "hardening-test", version: "0.0.0" });
  await client.connect(
    new StreamableHTTPClientTransport(new URL(`${h.baseUrl}/mcp`), {
      requestInit: { headers: { authorization: `Bearer ${accessToken}` } },
    }),
  );
  t.after(() => client.close());
  return client;
}

test("GET /web returns 404 even when ui.enabled is true", async (t) => {
  const h = await startHarness(t, { ui: { enabled: true } });

  for (const path of ["/web", "/web/login"]) {
    const res = await fetch(`${h.baseUrl}${path}`, { redirect: "manual" });
    assert.equal(res.status, 404, `${path} must not be served`);
  }
});

test("run_command does not pass server secrets to the command environment", async (t) => {
  const h = await startHarness(t, {});
  const previousClientSecret = process.env.GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET;
  const previousGhToken = process.env.GH_TOKEN;
  process.env.GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET = "hardening-test-client-secret-0123456789";
  process.env.GH_TOKEN = "github_pat_hardening_test";
  t.after(() => {
    if (previousClientSecret === undefined) delete process.env.GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET;
    else process.env.GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET = previousClientSecret;
    if (previousGhToken === undefined) delete process.env.GH_TOKEN;
    else process.env.GH_TOKEN = previousGhToken;
  });
  const client = await connectMcp(t, h);

  const result = await client.callTool({
    name: "run_command",
    arguments: { CommandLine: "env", toolSummary: "print environment", WaitMsBeforeAsync: 10_000 },
  });
  const text = (result.content as Array<{ type: string; text?: string }>)
    .map((block) => block.text ?? "")
    .join("\n");

  assert.match(text, /GH_TOKEN=github_pat_hardening_test/, "GH_TOKEN is meant for git and gh in commands");
  assert.doesNotMatch(text, /GEMINI_WORKSPACE_OAUTH_/);
  assert.ok(!text.includes(OWNER_TOKEN), "the owner password must not reach the command output");
  assert.ok(!text.includes("hardening-test-client-secret-0123456789"));
});

test("owner token failures lock POST /authorize for 15 minutes across all clients", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.parse("2026-12-18T00:00:00Z") });
  const h = await startHarness(t, { oauth: { ...DYNAMIC_OAUTH, maxDynamicClients: 20 } });
  const challenge = createHash("sha256").update(randomBytes(32).toString("base64url")).digest("base64url");

  for (let attempt = 1; attempt <= 10; attempt += 1) {
    // Each guess uses a newly registered client: the lock is global, not per client.
    const clientId = await registerClient(h);
    const rejected = await postAuthorize(h, clientId, `wrong-owner-token-${attempt}-0123456789`, challenge);
    assert.equal(rejected.status, 401, `attempt ${attempt} should be a plain rejection`);
  }

  const lockedClient = await registerClient(h);
  const locked = await postAuthorize(h, lockedClient, OWNER_TOKEN, challenge);
  assert.equal(locked.status, 429, "the correct owner token must not be checked while locked");

  t.mock.timers.tick(15 * 60_000 - 1);
  const stillLocked = await postAuthorize(h, lockedClient, OWNER_TOKEN, challenge);
  assert.equal(stillLocked.status, 429);

  t.mock.timers.tick(1);
  const unlocked = await postAuthorize(h, lockedClient, OWNER_TOKEN, challenge);
  assert.equal(unlocked.status, 302);
});

async function exchangeCode(
  h: Harness,
  clientId: string,
  auth: { secretInBody?: string; basic?: string },
): Promise<Response> {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const authorized = await postAuthorize(h, clientId, OWNER_TOKEN, challenge);
  assert.equal(authorized.status, 302, await authorized.clone().text());
  const code = new URL(authorized.headers.get("location")!).searchParams.get("code")!;

  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    code_verifier: verifier,
    redirect_uri: REDIRECT_URI,
    resource: `${PUBLIC_BASE_URL}/mcp`,
  });
  const headers: Record<string, string> = { "content-type": "application/x-www-form-urlencoded" };
  if (auth.basic !== undefined) {
    headers.authorization = `Basic ${Buffer.from(`${clientId}:${auth.basic}`).toString("base64")}`;
  } else {
    body.set("client_id", clientId);
    if (auth.secretInBody !== undefined) body.set("client_secret", auth.secretInBody);
  }
  return fetch(`${h.baseUrl}/token`, { method: "POST", headers, body });
}

test("a redirect_uri that only shares the host is rejected at registration and authorization", async (t) => {
  const dynamic = await startHarness(t, {});
  const registered = await fetch(`${dynamic.baseUrl}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      client_name: "same-host",
      redirect_uris: ["https://gemini.google.com/other"],
      token_endpoint_auth_method: "none",
    }),
  });
  assert.equal(registered.status, 400);

  const staticServer = await startHarness(t, { oauth: STATIC_OAUTH }, {
    GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET: STATIC_CLIENT_SECRET,
  });
  const challenge = createHash("sha256").update("verifier-for-redirect-test").digest("base64url");
  for (const other of ["https://gemini.google.com/other", "https://oauth-redirect.googleusercontent.com/r/x"]) {
    const res = await postAuthorize(staticServer, STATIC_CLIENT_ID, OWNER_TOKEN, challenge, other);
    assert.equal(res.status, 400, `${other} must not receive an authorization code`);
  }
});

test("POST /register is 404 when dynamicRegistration is false", async (t) => {
  const h = await startHarness(t, { oauth: STATIC_OAUTH }, {
    GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET: STATIC_CLIENT_SECRET,
  });
  const res = await fetch(`${h.baseUrl}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: [REDIRECT_URI], token_endpoint_auth_method: "none" }),
  });
  assert.equal(res.status, 404);
});

test("static client authenticates with the secret from the environment", async (t) => {
  const h = await startHarness(t, { oauth: STATIC_OAUTH }, {
    GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET: STATIC_CLIENT_SECRET,
  });

  const viaBody = await exchangeCode(h, STATIC_CLIENT_ID, { secretInBody: STATIC_CLIENT_SECRET });
  assert.equal(viaBody.status, 200, await viaBody.clone().text());
  const viaBasic = await exchangeCode(h, STATIC_CLIENT_ID, { basic: STATIC_CLIENT_SECRET });
  assert.equal(viaBasic.status, 200, await viaBasic.clone().text());

  const wrong = await exchangeCode(h, STATIC_CLIENT_ID, { secretInBody: "not-the-static-client-secret-0123456789" });
  assert.equal(wrong.status, 400);
  const missing = await exchangeCode(h, STATIC_CLIENT_ID, {});
  assert.equal(missing.status, 400);

  const stateFiles = await readdir(join(h.root, "state"), { recursive: true, withFileTypes: true });
  for (const entry of stateFiles.filter((e) => e.isFile())) {
    const name = join(entry.parentPath, entry.name);
    const bytes = await readFile(name);
    assert.ok(!bytes.includes(STATIC_CLIENT_SECRET), `the static client secret must not be stored in ${name}`);
  }
});

test("dynamic registration stops at maxDynamicClients", async (t) => {
  const h = await startHarness(t, { oauth: { ...DYNAMIC_OAUTH, maxDynamicClients: 3 } });
  for (let i = 0; i < 3; i += 1) await registerClient(h);
  const fourth = await fetch(`${h.baseUrl}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: [REDIRECT_URI], token_endpoint_auth_method: "none" }),
  });
  assert.equal(fourth.status, 400);
});

test("the HTTP server refuses to start without allowedRedirectUris", async (t) => {
  await assert.rejects(startHarness(t, { oauth: { dynamicRegistration: true } }), /allowedRedirectUris/);
});

test("a static client without a long enough secret refuses to serve", async (t) => {
  await assert.rejects(
    startHarness(t, { oauth: STATIC_OAUTH }, { GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET: "short" }),
    /GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET/,
  );
});

async function refreshGrant(h: Harness, clientId: string, refreshToken: string, secret?: string): Promise<Response> {
  const body = new URLSearchParams({ grant_type: "refresh_token", refresh_token: refreshToken, client_id: clientId });
  if (secret !== undefined) body.set("client_secret", secret);
  return fetch(`${h.baseUrl}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
  });
}

test("tokens of a client the current policy no longer admits are refused at /mcp and /token", async (t) => {
  const first = await startHarness(t, {});
  const clientId = await registerClient(first);
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const authorized = await postAuthorize(first, clientId, OWNER_TOKEN, challenge);
  const code = new URL(authorized.headers.get("location")!).searchParams.get("code")!;
  const issued = await fetch(`${first.baseUrl}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code", code, code_verifier: verifier, client_id: clientId,
      redirect_uri: REDIRECT_URI, resource: `${PUBLIC_BASE_URL}/mcp`,
    }),
  });
  const tokens = (await issued.json()) as { access_token: string; refresh_token: string };
  await first.close();

  // Restart on the same state with dynamic registration turned off.
  const second = await startHarness(t, { oauth: STATIC_OAUTH }, {
    GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET: STATIC_CLIENT_SECRET,
  }, first.root);
  const mcp = await fetch(`${second.baseUrl}/mcp`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${tokens.access_token}`,
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  });
  assert.equal(mcp.status, 401);
  const refreshed = await refreshGrant(second, clientId, tokens.refresh_token);
  assert.equal(refreshed.status, 400);
});

test("a former static client is never usable without its secret", async (t) => {
  const first = await startHarness(t, { oauth: { ...STATIC_OAUTH, dynamicRegistration: true } }, {
    GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET: STATIC_CLIENT_SECRET,
  });
  const issued = await exchangeCode(first, STATIC_CLIENT_ID, { secretInBody: STATIC_CLIENT_SECRET });
  const tokens = (await issued.json()) as { refresh_token: string };
  await first.close();

  // The owner rotates the static client id (and secret) while dynamic registration stays on.
  const second = await startHarness(t, {
    oauth: { allowedRedirectUris: [REDIRECT_URI], dynamicRegistration: true, staticClient: { clientId: "rotated-client" } },
  }, { GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET: `rotated-${STATIC_CLIENT_SECRET}` }, first.root);
  const refreshed = await refreshGrant(second, STATIC_CLIENT_ID, tokens.refresh_token);
  assert.equal(refreshed.status, 400, "the old static client id must not work as a public client");
});

test("the static client row does not use up the dynamic registration limit", async (t) => {
  const h = await startHarness(t, { oauth: { ...STATIC_OAUTH, dynamicRegistration: true, maxDynamicClients: 1 } }, {
    GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET: STATIC_CLIENT_SECRET,
  });
  await registerClient(h);
});

test("a static redirect URI written with a default port still matches", async (t) => {
  const h = await startHarness(t, {
    oauth: { allowedRedirectUris: ["https://gemini.google.com:443/callback"], staticClient: { clientId: STATIC_CLIENT_ID } },
  }, { GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET: STATIC_CLIENT_SECRET });
  const challenge = createHash("sha256").update("verifier-for-normalization").digest("base64url");
  const res = await postAuthorize(h, STATIC_CLIENT_ID, OWNER_TOKEN, challenge);
  assert.equal(res.status, 302, await res.clone().text());
});

test("a malformed Basic credential is a client error, not a server error", async (t) => {
  const h = await startHarness(t, { oauth: STATIC_OAUTH }, { GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET: STATIC_CLIENT_SECRET });
  const res = await fetch(`${h.baseUrl}/token`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization: `Basic ${Buffer.from("a:%zz").toString("base64")}`,
    },
    body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: "x" }),
  });
  assert.equal(res.status, 400);
  assert.doesNotMatch(await res.text(), /at .*\.(ts|js):\d+/);
});

test("the client secret is required only to serve HTTP, never to load the config", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "gemini-workspace-hardening-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(join(root, "config.jsonc"), JSON.stringify({ configVersion: 1, oauth: STATIC_OAUTH }));
  const config = loadConfig({ GEMINI_WORKSPACE_CONFIG_DIR: root, GEMINI_WORKSPACE_OAUTH_OWNER_TOKEN: OWNER_TOKEN });
  await assert.rejects(createServer(config), /GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET/);
});

test("a client secret outside the unreserved characters is refused", async (t) => {
  await assert.rejects(
    startHarness(t, { oauth: STATIC_OAUTH }, { GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET: "has+plus/and=equals-0123456789abcdef" }),
    /GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET/,
  );
});

test("the HTTP server refuses to start with no way for a client to register", async (t) => {
  await assert.rejects(startHarness(t, { oauth: { allowedRedirectUris: [REDIRECT_URI] } }), /staticClient|dynamicRegistration/);
});
