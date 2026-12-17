import { randomUUID } from "node:crypto";
import type { StatementSync } from "node:sqlite";
import type { OAuthRegisteredClientsStore } from "@modelcontextprotocol/sdk/server/auth/clients.js";
import { InvalidRequestError } from "@modelcontextprotocol/sdk/server/auth/errors.js";
import type { OAuthClientInformationFull } from "@modelcontextprotocol/sdk/shared/auth.js";
import { openDatabase, transaction, type DatabaseHandle } from "./db/client.js";

export interface PersistedAccessTokenRecord {
  clientId: string;
  scopes: string[];
  expiresAt: number;
  resource?: string;
}

export interface PersistedRefreshTokenRecord {
  clientId: string;
  scopes: string[];
  expiresAt: number;
  resource?: string;
}

export interface PersistedTokenPair {
  accessTokenHash: string;
  accessToken: PersistedAccessTokenRecord;
  refreshTokenHash: string;
  refreshToken: PersistedRefreshTokenRecord;
}

function normalizedUri(value: string): string | undefined {
  return URL.parse(value)?.href;
}

function redirectUriAllowed(redirectUri: string, allowedRedirectUris: string[]): boolean {
  const normalized = normalizedUri(redirectUri);
  return normalized !== undefined && allowedRedirectUris.some((allowed) => normalizedUri(allowed) === normalized);
}

export class SqliteOAuthStore {
  private readonly database: DatabaseHandle;
  private readonly getClientStmt: StatementSync;
  private readonly getAccessTokenStmt: StatementSync;
  private readonly getRefreshTokenStmt: StatementSync;
  private readonly deleteAccessTokenStmt: StatementSync;
  private readonly deleteRefreshTokenStmt: StatementSync;

  constructor(stateDir: string, private readonly refreshTokenGraceSeconds = 0) {
    this.database = openDatabase(stateDir);
    this.getClientStmt = this.database.sqlite.prepare(
      "select client_json from oauth_clients where client_id = ?",
    );
    this.getAccessTokenStmt = this.database.sqlite.prepare(
      "select client_id, scopes_json, expires_at, resource from oauth_access_tokens where token_hash = ?",
    );
    this.getRefreshTokenStmt = this.database.sqlite.prepare(
      "select client_id, scopes_json, expires_at, resource from oauth_refresh_tokens where token_hash = ?",
    );
    this.deleteAccessTokenStmt = this.database.sqlite.prepare(
      "delete from oauth_access_tokens where token_hash = ?",
    );
    this.deleteRefreshTokenStmt = this.database.sqlite.prepare(
      "delete from oauth_refresh_tokens where token_hash = ?",
    );
    this.deleteExpiredTokens(Math.floor(Date.now() / 1000));
  }

  getClient(clientId: string): OAuthClientInformationFull | undefined {
    // SAFETY: The surrounding checks or construction already match this type.
    const row = this.getClientStmt.get(clientId) as { client_json: string } | undefined;

    // SAFETY: The surrounding checks or construction already match this type.
    return row ? (JSON.parse(row.client_json) as OAuthClientInformationFull) : undefined;
  }

  registerClient(
    client: Omit<OAuthClientInformationFull, "client_id" | "client_id_issued_at">,
    allowedRedirectUris: string[],
    maxClients = Number.POSITIVE_INFINITY,
  ): OAuthClientInformationFull {
    if (!client.redirect_uris.every((uri) => redirectUriAllowed(String(uri), allowedRedirectUris))) {
      throw new InvalidRequestError("Client redirect_uri is not allowed for this Gemini Workspace server");
    }

    const registeredCount = (this.database.sqlite
      .prepare("select count(*) as n from oauth_clients where coalesce(json_extract(client_json, '$.gemini_workspace_static'), 0) = 0")
      .get() as { n: number }).n;
    if (registeredCount >= maxClients) {
      throw new InvalidRequestError("Too many registered clients for this Gemini Workspace server");
    }

    const now = Math.floor(Date.now() / 1000);

    const registered: OAuthClientInformationFull = {
      ...client,
      client_id: `gemini-workspace-${randomUUID()}`,
      client_id_issued_at: now,
      token_endpoint_auth_method: client.token_endpoint_auth_method ?? "none",
      grant_types: client.grant_types ?? ["authorization_code", "refresh_token"],
      response_types: client.response_types ?? ["code"],
    };

    this.database.sqlite
      .prepare("insert into oauth_clients (client_id, client_json, issued_at) values (?, ?, ?)")
      .run(registered.client_id, JSON.stringify(registered), now);

    return registered;
  }

  upsertClient(client: OAuthClientInformationFull): void {
    this.database.sqlite
      .prepare(
        `insert into oauth_clients (client_id, client_json, issued_at) values (?, ?, ?)
         on conflict(client_id) do update set client_json = excluded.client_json`,
      )
      .run(client.client_id, JSON.stringify(client), client.client_id_issued_at ?? Math.floor(Date.now() / 1000));
  }

  saveAccessToken(tokenHash: string, record: PersistedAccessTokenRecord): void {
    this.database.sqlite
      .prepare(
        `insert into oauth_access_tokens (token_hash, client_id, scopes_json, expires_at, resource)
         values (?, ?, ?, ?, ?)
         on conflict(token_hash) do update set
           client_id = excluded.client_id,
           scopes_json = excluded.scopes_json,
           expires_at = excluded.expires_at,
           resource = excluded.resource`,
      )
      .run(
        tokenHash,
        record.clientId,
        JSON.stringify(record.scopes),
        record.expiresAt,
        record.resource ?? null,
      );
  }

  getAccessToken(tokenHash: string): PersistedAccessTokenRecord | undefined {
    // SAFETY: The surrounding checks or construction already match this type.
    const row = this.getAccessTokenStmt.get(tokenHash) as
      | {
          client_id: string;
          scopes_json: string;
          expires_at: number;
          resource: string | null;
        }
      | undefined;

    return row ? rowToAccessTokenRecord(row) : undefined;
  }

  deleteAccessToken(tokenHash: string): void {
    this.deleteAccessTokenStmt.run(tokenHash);
  }

  saveRefreshToken(tokenHash: string, record: PersistedRefreshTokenRecord): void {
    this.database.sqlite
      .prepare(
        `insert into oauth_refresh_tokens (token_hash, client_id, scopes_json, expires_at, resource)
         values (?, ?, ?, ?, ?)
         on conflict(token_hash) do update set
           client_id = excluded.client_id,
           scopes_json = excluded.scopes_json,
           expires_at = excluded.expires_at,
           resource = excluded.resource`,
      )
      .run(
        tokenHash,
        record.clientId,
        JSON.stringify(record.scopes),
        record.expiresAt,
        record.resource ?? null,
      );
  }

  saveTokenPair(pair: PersistedTokenPair, consumedRefreshTokenHash?: string): boolean {
    return transaction(this.database.sqlite, () => {
      if (consumedRefreshTokenHash) {
        const now = Math.floor(Date.now() / 1000);

        // Retried rotations must not extend the original grace deadline or TTL.
        const result = this.refreshTokenGraceSeconds > 0
          ? this.database.sqlite
              .prepare("update oauth_refresh_tokens set expires_at = min(expires_at, ?) where token_hash = ? and expires_at >= ?")
              .run(now + this.refreshTokenGraceSeconds, consumedRefreshTokenHash, now)
          : this.database.sqlite
              .prepare("delete from oauth_refresh_tokens where token_hash = ?")
              .run(consumedRefreshTokenHash);

        if (result.changes !== 1) return false;
      }

      this.saveAccessToken(pair.accessTokenHash, pair.accessToken);
      this.saveRefreshToken(pair.refreshTokenHash, pair.refreshToken);

      return true;
    }, "immediate");
  }

  getRefreshToken(tokenHash: string): PersistedRefreshTokenRecord | undefined {
    // SAFETY: The surrounding checks or construction already match this type.
    const row = this.getRefreshTokenStmt.get(tokenHash) as
      | {
          client_id: string;
          scopes_json: string;
          expires_at: number;
          resource: string | null;
        }
      | undefined;

    return row ? rowToRefreshTokenRecord(row) : undefined;
  }

  deleteRefreshToken(tokenHash: string): void {
    this.deleteRefreshTokenStmt.run(tokenHash);
  }

  close(): void {
    this.database.close();
  }

  private deleteExpiredTokens(nowSeconds: number): void {
    this.database.sqlite.prepare("delete from oauth_access_tokens where expires_at < ?").run(nowSeconds);
    this.database.sqlite.prepare("delete from oauth_refresh_tokens where expires_at < ?").run(nowSeconds);
  }
}

const STATIC_CLIENT_MARKER = "gemini_workspace_static";

export interface OAuthClientPolicy {
  allowedRedirectUris: string[];
  dynamicRegistration: boolean;
  maxDynamicClients: number;
  staticClient: { clientId: string; clientSecret: string } | null;
}

export class SqliteOAuthClientsStore implements OAuthRegisteredClientsStore {
  // The MCP SDK mounts /register only when this method exists, so it is left undefined when
  // dynamic registration is off.
  readonly registerClient?: (
    client: Omit<OAuthClientInformationFull, "client_id" | "client_id_issued_at">,
  ) => OAuthClientInformationFull;

  constructor(
    private readonly store: SqliteOAuthStore,
    private readonly policy: OAuthClientPolicy,
  ) {
    if (policy.staticClient) {
      // Tokens reference oauth_clients by foreign key, so the static client needs a row; the secret
      // stays out of it and is merged back from memory in getClient.
      const { client_secret: _secret, ...withoutSecret } = this.staticClientInfo(policy.staticClient);
      // Marked so the SQLite path never returns it (without its secret it would pass as a public client).
      this.store.upsertClient({ ...withoutSecret, [STATIC_CLIENT_MARKER]: true } as OAuthClientInformationFull);
    }

    if (policy.dynamicRegistration) {
      this.registerClient = (client) =>
        this.store.registerClient(client, policy.allowedRedirectUris, policy.maxDynamicClients);
    }
  }

  getClient(clientId: string): OAuthClientInformationFull | undefined {
    const staticClient = this.policy.staticClient;
    if (staticClient && clientId === staticClient.clientId) {
      return this.staticClientInfo(staticClient);
    }

    // Clients stored under an earlier policy stay in SQLite; refuse them unless the current policy
    // still admits them (dynamic registration on, every redirect URI still listed).
    if (!this.policy.dynamicRegistration) return undefined;
    const stored = this.store.getClient(clientId);
    if (!stored || (stored as Record<string, unknown>)[STATIC_CLIENT_MARKER] === true) return undefined;
    if (!stored.redirect_uris.every((uri) => redirectUriAllowed(String(uri), this.policy.allowedRedirectUris))) {
      return undefined;
    }
    return stored;
  }

  private staticClientInfo(staticClient: { clientId: string; clientSecret: string }): OAuthClientInformationFull {
    return {
      client_id: staticClient.clientId,
      client_secret: staticClient.clientSecret,
      client_name: "Gemini",
      redirect_uris: this.policy.allowedRedirectUris,
      token_endpoint_auth_method: "client_secret_post",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    };
  }
}

function rowToAccessTokenRecord(row: {
  client_id: string;
  scopes_json: string;
  expires_at: number;
  resource: string | null;
}): PersistedAccessTokenRecord {
  return {
    clientId: row.client_id,
    // SAFETY: The surrounding checks or construction already match this type.
    scopes: JSON.parse(row.scopes_json) as string[],
    expiresAt: row.expires_at,
    resource: row.resource ?? undefined,
  };
}

function rowToRefreshTokenRecord(row: {
  client_id: string;
  scopes_json: string;
  expires_at: number;
  resource: string | null;
}): PersistedRefreshTokenRecord {
  return {
    clientId: row.client_id,
    // SAFETY: The surrounding checks or construction already match this type.
    scopes: JSON.parse(row.scopes_json) as string[],
    expiresAt: row.expires_at,
    resource: row.resource ?? undefined,
  };
}
