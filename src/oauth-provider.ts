import { timingSafeEqual, randomBytes, randomUUID, createHash } from "node:crypto";
import type { Response } from "express";
import type { OAuthRegisteredClientsStore } from "@modelcontextprotocol/sdk/server/auth/clients.js";
import type { OAuthServerProvider, AuthorizationParams } from "@modelcontextprotocol/sdk/server/auth/provider.js";
import { AccessDeniedError, InvalidGrantError, InvalidRequestError, InvalidTokenError } from "@modelcontextprotocol/sdk/server/auth/errors.js";
import type { AuthInfo } from "@modelcontextprotocol/sdk/server/auth/types.js";
import type {
  OAuthClientInformationFull,
  OAuthTokenRevocationRequest,
  OAuthTokens,
} from "@modelcontextprotocol/sdk/shared/auth.js";
import { checkResourceAllowed, resourceUrlFromServerUrl } from "@modelcontextprotocol/sdk/shared/auth-utils.js";
import { SqliteOAuthClientsStore, SqliteOAuthStore, type PersistedAccessTokenRecord } from "./oauth-store.js";

export interface OAuthConfig {
  ownerToken: string;
  accessTokenTtlSeconds: number;
  refreshTokenTtlSeconds: number;
  refreshTokenGraceSeconds?: number;
  scopes: string[];
  allowedResourceUrls: string[];
  allowedRedirectUris: string[];
  dynamicRegistration: boolean;
  maxDynamicClients: number;
  staticClient: { clientId: string; clientSecret: string } | null;
}

interface AuthorizationCodeRecord {
  clientId: string;
  params: AuthorizationParams;
  expiresAtMs: number;
}

const CODE_TTL_MS = 5 * 60 * 1000;

// The owner password is the only secret between the public internet and a shell. Failures are
// counted for the whole server, not per IP or client: there is a single owner, and addresses seen
// behind the tunnel cannot be trusted.
export const OWNER_TOKEN_MAX_FAILURES = 10;
export const OWNER_TOKEN_WINDOW_MS = 15 * 60_000;

function randomToken(): string {
  return randomBytes(32).toString("base64url");
}

function safeEquals(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);

  if (left.byteLength !== right.byteLength) return false;

  return timingSafeEqual(left, right);
}

function htmlEscape(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

const DEFAULT_DISPLAY_NAME = "Workspace MCP";
const DEFAULT_SCOPE = "workspace-mcp";

function formHtml(params: {
  error?: string;
  displayName: string;
  clientName: string;
  scopes: string[];
  resource?: URL;
  fields: Record<string, string | undefined>;
}): string {
  const escapedDisplayName = htmlEscape(params.displayName);
  const scopeText = params.scopes.length > 0 ? params.scopes.join(" ") : DEFAULT_SCOPE;
  const resourceText = params.resource?.href ?? `${params.displayName} MCP endpoint`;

  const error = params.error
    ? `<p class="error">${htmlEscape(params.error)}</p>`
    : "";

  const hiddenFields = Object.entries(params.fields)
    .filter((entry): entry is [string, string] => entry[1] !== undefined)
    .map(([name, value]) => `        <input type="hidden" name="${htmlEscape(name)}" value="${htmlEscape(value)}" />`)
    .join("\n");

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Connect ${escapedDisplayName}</title>
    <style>
      body { font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }
      main { max-width: 440px; margin: 12vh auto; padding: 32px; background: #111827; border: 1px solid #334155; border-radius: 18px; box-shadow: 0 24px 80px rgba(0,0,0,.35); }
      h1 { margin: 0 0 12px; font-size: 28px; }
      p { line-height: 1.5; color: #cbd5e1; }
      dl { padding: 16px; background: #020617; border-radius: 12px; }
      dt { color: #94a3b8; font-size: 12px; text-transform: uppercase; letter-spacing: .06em; }
      dd { margin: 4px 0 12px; word-break: break-word; }
      label { display: block; margin: 18px 0 8px; font-weight: 600; }
      input { box-sizing: border-box; width: 100%; padding: 12px 14px; border-radius: 10px; border: 1px solid #475569; background: #020617; color: #e2e8f0; font-size: 16px; }
      button { margin-top: 18px; width: 100%; border: 0; border-radius: 10px; padding: 12px 14px; font-weight: 700; color: #020617; background: #38bdf8; cursor: pointer; }
      .error { color: #fecaca; background: #7f1d1d; border-radius: 10px; padding: 10px 12px; }
      .warning { color: #fde68a; }
    </style>
  </head>
  <body>
    <main>
      <h1>Connect ${escapedDisplayName}</h1>
      <p class="warning">Only approve this if you are intentionally connecting your own MCP client to this server.</p>
      ${error}
      <dl>
        <dt>Client</dt><dd>${htmlEscape(params.clientName)}</dd>
        <dt>Scope</dt><dd>${htmlEscape(scopeText)}</dd>
        <dt>Resource</dt><dd>${htmlEscape(resourceText)}</dd>
      </dl>
      <form method="post">
${hiddenFields}
        <label for="owner_token">Owner password</label>
        <input id="owner_token" name="owner_token" type="password" autocomplete="current-password" autofocus required />
        <button type="submit">Authorize ${escapedDisplayName}</button>
      </form>
    </main>
  </body>
</html>`;
}

function requestedScopesAllowed(requested: string[], supported: string[]): boolean {
  return requested.every((scope) => supported.includes(scope));
}

// Tokens issued before the renames carry the old "devspace" or "gemini-workspace" scope.
const LEGACY_SCOPE_ALIASES: Readonly<Record<string, string>> = {
  devspace: DEFAULT_SCOPE,
  "gemini-workspace": DEFAULT_SCOPE,
};

export function canonicalScopes(scopes: string[]): string[] {
  return [...new Set(scopes.map((scope) => (Object.hasOwn(LEGACY_SCOPE_ALIASES, scope) ? LEGACY_SCOPE_ALIASES[scope]! : scope)))];
}

const TOKEN_CACHE_TTL_MS = 30_000;
const TOKEN_CACHE_MAX_ENTRIES = 256;

export class SingleUserOAuthProvider implements OAuthServerProvider {
  readonly clientsStore: OAuthRegisteredClientsStore;
  private readonly codes = new Map<string, AuthorizationCodeRecord>();
  private ownerTokenFailures: number[] = [];
  private readonly tokenCache = new Map<string, { record: PersistedAccessTokenRecord; cachedAtMs: number }>();
  private readonly oauthStore: SqliteOAuthStore;
  private readonly resourceServerUrl: URL;
  private readonly allowedResourceUrls: Set<string>;

  private readonly config: OAuthConfig;
  private readonly displayName: string;

  constructor(
    config: OAuthConfig,
    resourceServerUrl: URL,
    stateDir: string,
    displayName = DEFAULT_DISPLAY_NAME,
  ) {
    this.config = { ...config, scopes: canonicalScopes(config.scopes) };
    this.displayName = displayName;
    this.resourceServerUrl = resourceUrlFromServerUrl(resourceServerUrl);
    this.allowedResourceUrls = new Set(
      config.allowedResourceUrls.map((url) => resourceUrlFromServerUrl(url).href),
    );
    this.oauthStore = new SqliteOAuthStore(stateDir, config.refreshTokenGraceSeconds ?? 0);
    this.clientsStore = new SqliteOAuthClientsStore(this.oauthStore, {
      allowedRedirectUris: config.allowedRedirectUris,
      dynamicRegistration: config.dynamicRegistration,
      maxDynamicClients: config.maxDynamicClients,
      staticClient: config.staticClient,
    });
  }

  async authorize(
    client: OAuthClientInformationFull,
    params: AuthorizationParams,
    res: Response,
  ): Promise<void> {
    if (params.scopes) params = { ...params, scopes: canonicalScopes(params.scopes) };

    if (!params.resource || !this.isResourceAllowed(params.resource)) {
      throw new InvalidRequestError("Invalid or missing OAuth resource");
    }

    if (!requestedScopesAllowed(params.scopes ?? [], this.config.scopes)) {
      throw new InvalidRequestError("Requested scope is not supported");
    }

    if (res.req.method !== "POST") {
      res.status(200).setHeader("Content-Type", "text/html; charset=utf-8");
      res.send(
        formHtml({
          displayName: this.displayName,
          clientName: client.client_name ?? client.client_id,
          scopes: params.scopes ?? this.config.scopes,
          resource: params.resource,
          fields: authorizationFormFields(client, params),
        }),
      );

      return;
    }

    const now = Date.now();
    this.ownerTokenFailures = this.ownerTokenFailures.filter((at) => now - at < OWNER_TOKEN_WINDOW_MS);

    if (this.ownerTokenFailures.length >= OWNER_TOKEN_MAX_FAILURES) {
      res.status(429).setHeader("Content-Type", "text/html; charset=utf-8");
      res.send(
        formHtml({
          error: "Too many failed attempts. Try again later.",
          displayName: this.displayName,
          clientName: client.client_name ?? client.client_id,
          scopes: params.scopes ?? this.config.scopes,
          resource: params.resource,
          fields: authorizationFormFields(client, params),
        }),
      );

      return;
    }

    const providedToken = String(res.req.body?.owner_token ?? "");

    if (!safeEquals(providedToken, this.config.ownerToken)) {
      this.ownerTokenFailures.push(now);
      res.status(401).setHeader("Content-Type", "text/html; charset=utf-8");
      res.send(
        formHtml({
          error: "The Owner password was not accepted.",
          displayName: this.displayName,
          clientName: client.client_name ?? client.client_id,
          scopes: params.scopes ?? this.config.scopes,
          resource: params.resource,
          fields: authorizationFormFields(client, params),
        }),
      );

      return;
    }

    const code = `code-${randomUUID()}`;
    this.codes.set(code, {
      clientId: client.client_id,
      params,
      expiresAtMs: Date.now() + CODE_TTL_MS,
    });

    const redirectUrl = new URL(params.redirectUri);
    redirectUrl.searchParams.set("code", code);

    if (params.state !== undefined) redirectUrl.searchParams.set("state", params.state);
    res.redirect(302, redirectUrl.href);
  }

  async challengeForAuthorizationCode(
    client: OAuthClientInformationFull,
    authorizationCode: string,
  ): Promise<string> {
    const record = this.validCodeRecord(client, authorizationCode);

    return record.params.codeChallenge;
  }

  async exchangeAuthorizationCode(
    client: OAuthClientInformationFull,
    authorizationCode: string,
    _codeVerifier?: string,
    redirectUri?: string,
    resource?: URL,
  ): Promise<OAuthTokens> {
    const record = this.validCodeRecord(client, authorizationCode);

    if (redirectUri && redirectUri !== record.params.redirectUri) {
      throw new InvalidGrantError("redirect_uri does not match the authorization request");
    }

    if (resource && (!record.params.resource || !sameResource(resource, record.params.resource))) {
      throw new InvalidGrantError("Invalid resource");
    }

    this.codes.delete(authorizationCode);

    return this.issueTokens(client.client_id, record.params.scopes ?? this.config.scopes, record.params.resource);
  }

  async exchangeRefreshToken(
    client: OAuthClientInformationFull,
    refreshToken: string,
    scopes?: string[],
    resource?: URL,
  ): Promise<OAuthTokens> {
    const refreshTokenHash = hashToken(refreshToken);
    const record = this.oauthStore.getRefreshToken(refreshTokenHash);

    if (!record || record.clientId !== client.client_id || record.expiresAt < Math.floor(Date.now() / 1000)) {
      throw new InvalidGrantError("Invalid refresh token");
    }

    const recordedResource = record.resource ? new URL(record.resource) : undefined;

    if (!recordedResource || !this.isResourceAllowed(recordedResource)) {
      throw new InvalidGrantError("Invalid resource");
    }

    if (resource && !sameResource(resource, recordedResource)) {
      throw new InvalidGrantError("Invalid resource");
    }

    const grantedScopes = canonicalScopes(record.scopes);
    const requestedScopes = scopes ? canonicalScopes(scopes) : grantedScopes;

    if (!requestedScopes.every((scope) => grantedScopes.includes(scope))) {
      throw new AccessDeniedError("Refresh token cannot grant requested scopes");
    }

    return this.issueTokens(
      client.client_id,
      requestedScopes,
      resource ?? recordedResource,
      refreshTokenHash,
    );
  }

  async verifyAccessToken(token: string): Promise<AuthInfo> {
    const tokenHash = hashToken(token);
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const cached = this.tokenCache.get(tokenHash);
    let record: PersistedAccessTokenRecord | undefined;
    if (cached && nowMs - cached.cachedAtMs < TOKEN_CACHE_TTL_MS && cached.record.expiresAt >= nowSec) {
      record = cached.record;
    } else {
      record = this.oauthStore.getAccessToken(tokenHash);
      if (record && record.expiresAt >= nowSec) {
        if (this.tokenCache.size >= TOKEN_CACHE_MAX_ENTRIES) {
          this.tokenCache.clear();
        }
        this.tokenCache.set(tokenHash, { record, cachedAtMs: nowMs });
      } else {
        this.tokenCache.delete(tokenHash);
      }
    }

    if (!record || record.expiresAt < nowSec) {
      throw new InvalidTokenError("Invalid or expired access token");
    }

    // A token outlives its client's admission: refuse it once the current policy no longer admits the client.
    if (!(await this.clientsStore.getClient(record.clientId))) {
      throw new InvalidTokenError("Invalid or expired access token");
    }

    return {
      token,
      clientId: record.clientId,
      scopes: canonicalScopes(record.scopes),
      expiresAt: record.expiresAt,
      resource: record.resource ? new URL(record.resource) : undefined,
    };
  }

  async revokeToken(_client: OAuthClientInformationFull, request: OAuthTokenRevocationRequest): Promise<void> {
    const hashed = hashToken(request.token);
    this.tokenCache.delete(hashed);
    this.oauthStore.deleteAccessToken(hashed);
    this.oauthStore.deleteRefreshToken(hashed);
  }

  close(): void {
    this.oauthStore.close();
  }

  isResourceAllowed(resource: URL): boolean {
    return checkResourceAllowed({
      requestedResource: resource,
      configuredResource: this.resourceServerUrl,
    }) || this.allowedResourceUrls.has(resourceUrlFromServerUrl(resource).href);
  }

  private validCodeRecord(
    client: OAuthClientInformationFull,
    authorizationCode: string,
  ): AuthorizationCodeRecord {
    const record = this.codes.get(authorizationCode);

    if (!record || record.clientId !== client.client_id || record.expiresAtMs < Date.now()) {
      throw new InvalidGrantError("Invalid authorization code");
    }

    return record;
  }

  private issueTokens(
    clientId: string,
    scopes: string[],
    resource?: URL,
    consumedRefreshTokenHash?: string,
  ): OAuthTokens {
    const now = Math.floor(Date.now() / 1000);
    const accessToken = randomToken();
    const refreshToken = randomToken();
    const accessExpiresAt = now + this.config.accessTokenTtlSeconds;
    const refreshExpiresAt = now + this.config.refreshTokenTtlSeconds;

    const saved = this.oauthStore.saveTokenPair(
      {
        accessTokenHash: hashToken(accessToken),
        accessToken: {
          clientId,
          scopes,
          expiresAt: accessExpiresAt,
          resource: resource?.href,
        },
        refreshTokenHash: hashToken(refreshToken),
        refreshToken: {
          clientId,
          scopes,
          expiresAt: refreshExpiresAt,
          resource: resource?.href,
        },
      },
      consumedRefreshTokenHash,
    );

    if (!saved) {
      throw new InvalidGrantError("Invalid refresh token");
    }

    return {
      access_token: accessToken,
      token_type: "bearer",
      expires_in: this.config.accessTokenTtlSeconds,
      refresh_token: refreshToken,
      scope: scopes.join(" "),
    };
  }
}

function authorizationFormFields(
  client: OAuthClientInformationFull,
  params: AuthorizationParams,
) {
  return {
    response_type: "code",
    client_id: client.client_id,
    redirect_uri: params.redirectUri,
    code_challenge: params.codeChallenge,
    code_challenge_method: "S256",
    scope: params.scopes?.join(" "),
    state: params.state,
    resource: params.resource?.href,
  };
}

function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("base64url");
}

function sameResource(left: URL, right: URL): boolean {
  return resourceUrlFromServerUrl(left).href === resourceUrlFromServerUrl(right).href;
}
