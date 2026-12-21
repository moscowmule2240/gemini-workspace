import { randomUUID } from "node:crypto";
import { realpath } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { mcpAuthRouter, getOAuthProtectedResourceMetadataUrl } from "@modelcontextprotocol/sdk/server/auth/router.js";
import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { hostHeaderValidation, localhostHostValidation } from "@modelcontextprotocol/sdk/server/middleware/hostHeaderValidation.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { resourceUrlFromServerUrl } from "@modelcontextprotocol/sdk/shared/auth-utils.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import express, { type NextFunction, type Request, type Response } from "express";
import { ActivityStore } from "./activity-store.js";
import { AgyBridge, buildServerInstructions, type BridgeToolCallResult } from "./agy-bridge.js";
import { callFastTool, fastToolDefinitions, isFastTool } from "./fast-tools.js";
import { loadConfig, type ServerConfig } from "./config.js";
import { logEvent, requestIp, requestPath } from "./logger.js";
import { canonicalScopes, SingleUserOAuthProvider } from "./oauth-provider.js";
import { shutdownHttpServer } from "./server-shutdown.js";
import { discoverLocalSkills, formatSkillsForInstructions } from "./skills.js";
import { isChangingCall, RepoInstructionTracker, toolTouchedPaths, type InstructionAttachment } from "./repo-instructions.js";
import { GEMINI_WORKSPACE_VERSION } from "./version.js";

const NOT_EXECUTED_NOTE =
  "This call was not executed: the instructions above apply to the files it changes and had not been shown yet. Check the change against them, then make the call again.";

// Which MCP session a request belongs to and what it asked for, to see how clients open and reuse sessions.
// The session id (shortened) and whether a bearer token came are logged for every request to the MCP
// handler, so refused ones (a DELETE answered 401) can be followed too. The JSON-RPC methods come from
// the body, which anyone on the tunnel can send, so only authenticated requests log them, bounded.
function mcpRequestFields(req: Request, res: Response): Record<string, unknown> {
  if (!res.locals.mcpHandler) return {};
  const sent = req.header("mcp-session-id")?.trim();
  const issued = res.getHeader("mcp-session-id");
  const authorization = req.header("authorization")?.trim() ?? "";
  const auth = authorization === "" ? "none" : /^bearer\s/i.test(authorization) ? "bearer" : "other";
  if (!res.locals.mcpAuthorized) return { mcpSessionId: sent ? sent.slice(0, 12) : null, auth };
  const messages: unknown[] = Array.isArray(req.body) ? req.body.slice(0, 5) : req.body ? [req.body] : [];
  const methods = messages
    .map((m) => (typeof m === "object" && m !== null && typeof (m as { method?: unknown }).method === "string" ? (m as { method: string }).method.slice(0, 64) : undefined))
    .filter((m): m is string => Boolean(m));
  return {
    mcpSessionId: sent ? sent.slice(0, 12) : null,
    auth,
    ...(typeof issued === "string" && issued !== sent ? { issuedSessionId: issued.slice(0, 12) } : {}),
    ...(methods.length > 0 ? { rpc: methods.join(",") } : {}),
  };
}

export interface RunningServer {
  app: express.Express;
  config: ServerConfig;
  bridge: AgyBridge;
  close(): Promise<void>;
}

export interface CreateServerOptions {
  bridge?: AgyBridge;
}

export async function createServer(
  config: ServerConfig = loadConfig(),
  options: CreateServerOptions = {},
): Promise<RunningServer> {
  validateHttpOAuthConfig(config);

  const app = express();
  if (config.logging.trustProxy !== false) {
    app.set("trust proxy", config.logging.trustProxy);
  }

  app.use((req, res, next) => {
    const startedAt = performance.now();
    res.on("finish", () => {
      const path = requestPath(req);
      if (!config.logging.requests) return;
      logEvent(config.logging, "info", "http_request", {
        method: req.method,
        path,
        status: res.statusCode,
        durationMs: Math.round(performance.now() - startedAt),
        ip: requestIp(req, config.logging.trustProxy) ?? null,
        host: req.header("host") ?? null,
        userAgent: req.header("user-agent") ?? null,
        ...mcpRequestFields(req, res),
      });
    });
    next();
  });

  app.use(express.json({ limit: "16mb" }));

  const allowedHosts = config.allowedHosts.includes("*")
    ? undefined
    : Array.from(new Set([config.host, ...config.allowedHosts]));
  if (allowedHosts) {
    app.use(hostHeaderValidation(allowedHosts));
  } else if (["127.0.0.1", "localhost", "::1"].includes(config.host)) {
    app.use(localhostHostValidation());
  }

  const mcpUrl = new URL("/mcp", config.publicBaseUrl);
  const resourceServerUrl = resourceUrlFromServerUrl(mcpUrl);
  const supportedScopes = canonicalScopes(config.oauth.scopes);
  const oauthProvider = new SingleUserOAuthProvider(config.oauth, mcpUrl, config.stateDir, config.displayName);

  const bearerAuth = requireBearerAuth({
    verifier: oauthProvider,
    requiredScopes: [supportedScopes[0] ?? "workspace-mcp"],
    resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(resourceServerUrl),
  });

  const ownsBridge = !options.bridge;
  const bridge = options.bridge ?? new AgyBridge(config.agy, config.logging);
  if (ownsBridge) {
    await bridge.start();
  }

  // Hardened for public exposure: code mode (node:vm in the server process) and the /web UI are
  // never mounted, whatever the config says.
  const activityStore = config.activity.enabled
    ? new ActivityStore(config.stateDir, config.activity.maxCalls)
    : undefined;

  const SKILLS_CACHE_TTL_MS = 30_000;
  let cachedSkillsText = "";
  let cachedSkillsAt = -Infinity;
  const formatCurrentSkills = config.skills.attachToToolResult
    ? () => {
        const now = Date.now();
        if (now - cachedSkillsAt < SKILLS_CACHE_TTL_MS && now >= cachedSkillsAt) {
          return cachedSkillsText;
        }
        cachedSkillsText = formatSkillsForInstructions(discoverLocalSkills(config.skills), config.skills.maxPromptChars);
        cachedSkillsAt = now;
        return cachedSkillsText;
      }
    : undefined;
  const repoInstructions = new RepoInstructionTracker(config.instructions.globalFiles, formatCurrentSkills);
  const discoveredSkills = discoverLocalSkills(config.skills);
  const instructions = buildServerInstructions(config.agy.holdMs, {
    skillsSection: config.skills.attachToToolResult
      ? undefined
      : formatSkillsForInstructions(discoveredSkills, config.skills.maxPromptChars),
    codeModeEnabled: false,
    attachesRepoInstructions: true,
    environment: config.instructions.environment,
  });
  const cachedAllTools = [
    ...(await bridge.listTools()),
    ...fastToolDefinitions(),
  ];

  // The MCP SDK reads client credentials from the form body only (client_secret_post); accept
  // client_secret_basic as well, since the connector's choice is not documented.
  app.use(["/token", "/revoke"], express.urlencoded({ extended: false }), clientSecretBasicToPost);

  app.use(
    mcpAuthRouter({
      provider: oauthProvider,
      issuerUrl: new URL(config.publicBaseUrl),
      baseUrl: new URL(config.publicBaseUrl),
      resourceServerUrl,
      scopesSupported: supportedScopes,
      resourceName: config.displayName,
    }),
  );

  app.get("/healthz", (_req, res) => {
    res.json({
      ok: true,
      name: config.serverName,
      displayName: config.displayName,
      version: GEMINI_WORKSPACE_VERSION,
      activeSessions: bridge.activeSessionCount(),
      skillsCount: discoveredSkills.length,
      codeMode: false,
      webUi: false,
    });
  });

  app.all("/mcp", async (req, res) => {
    // Express also routes /MCP and /mcp/ here; the request log keys on this mark, not on the path.
    res.locals.mcpHandler = true;
    try {
      await new Promise<void>((resolveAuth, rejectAuth) => {
        const finished = () => resolveAuth();
        res.once("finish", finished);
        bearerAuth(req, res, (err?: unknown) => {
          res.off("finish", finished);
          if (err) rejectAuth(err);
          else resolveAuth();
        });
      });
      if (res.headersSent) return;

      if (!req.auth?.resource || !oauthProvider.isResourceAllowed(req.auth.resource)) {
        sendJsonRpcError(res, 401, -32001, "Unauthorized");
        return;
      }
      res.locals.mcpAuthorized = true;

      if (req.method === "GET") {
        sendJsonRpcError(res, 405, -32000, "Method not allowed.");
        return;
      }

      const incomingSessionId = req.header("mcp-session-id")?.trim() || undefined;

      if (req.method === "DELETE") {
        bridge.dropMcpSession(incomingSessionId);
        if (incomingSessionId) repoInstructions.forget(incomingSessionId);
        res.status(200).end();
        return;
      }

      if (req.method !== "POST") {
        sendJsonRpcError(res, 405, -32000, "Method not allowed.");
        return;
      }

      const isInit = isInitializePayload(req.body);
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: isInit && !incomingSessionId ? () => randomUUID() : undefined,
      });

      const mcpServer = new Server(
        { name: config.serverName, title: config.displayName, version: GEMINI_WORKSPACE_VERSION },
        {
          capabilities: { tools: {} },
          instructions,
        },
      );

      mcpServer.setRequestHandler(ListToolsRequestSchema, async () => ({
        tools: cachedAllTools,
      }));

      mcpServer.setRequestHandler(CallToolRequestSchema, async (callReq, extra) => {
        const { name, arguments: rawToolArgs } = callReq.params;
        const toolArgs = rawToolArgs as Record<string, unknown> | undefined;
        const sessionKey = incomingSessionId ?? "stateless";
        const touchedPaths = toolTouchedPaths(name, toolArgs);
        const changing = isChangingCall(name, toolArgs);
        // Disabled tools fail on their own; holding them back for instructions would only ask for a retry that fails.
        const runnable = isFastTool(name) || bridge.isToolExposed(name);
        const attachInstructions = async (): Promise<InstructionAttachment> => {
          try {
            return await repoInstructions.attachmentFor(sessionKey, touchedPaths, changing ? { name, args: toolArgs } : undefined);
          } catch {
            // Attaching instructions must never fail a primary tool call.
            return { text: "", holdChange: false, shown: [] };
          }
        };

        let result: BridgeToolCallResult | undefined;
        // A changing call does not run until the instructions for the paths it changes have been read,
        // so the first change in a directory already follows them.
        const preAttachment = changing && runnable ? await attachInstructions() : undefined;
        const t0 = Date.now();
        const held = Boolean(preAttachment?.holdChange);
        if (held) {
          result = {
            content: [{ type: "text" as const, text: NOT_EXECUTED_NOTE }],
            isError: true,
          };
        } else {
          try {
            if (isFastTool(name)) {
              result = await callFastTool(name, toolArgs);
            } else {
              result = await bridge.callTool(incomingSessionId, name, toolArgs);
            }
          } catch (error) {
            result = {
              content: [
                {
                  type: "text" as const,
                  text: error instanceof Error ? error.message : String(error),
                },
              ],
              isError: true,
            };
          }
        }

        const durationMs = Date.now() - t0;
        // The bridge logs its own tools; fast tools and calls held back here are logged by the server.
        if (isFastTool(name) || held) {
          logEvent(config.logging, "info", "tool_call", {
            tool: name,
            mcpSessionId: sessionKey.slice(0, 12),
            durationMs,
            isError: Boolean(result.isError),
            ...(held ? { heldForInstructions: true } : {}),
          });
        }

        if (config.activity.enabled && activityStore) {
          try {
            const outputText = result.content
              .map((c) => (c.type === "text" ? c.text : `[${c.type}]`))
              .join("\n");
            activityStore.recordCall({
              mcpSessionId: incomingSessionId,
              tool: name,
              args: toolArgs,
              outputText,
              durationMs,
              isError: Boolean(result.isError),
            });
          } catch {
            // Activity journaling must never fail a primary tool call.
          }
        }

        const attachment = preAttachment ?? (!changing && runnable && !extra.signal.aborted ? await attachInstructions() : undefined);
        if (!attachment?.text) return result;
        if (extra.signal.aborted) {
          // The client is gone; the instructions were not seen, so the next call brings them again.
          repoInstructions.withdraw(sessionKey, attachment);
          return result;
        }
        return { ...result, content: [{ type: "text" as const, text: attachment.text }, ...result.content] };
      });

      res.on("close", () => {
        void transport.close();
        void mcpServer.close();
      });

      await mcpServer.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (error) {
      logEvent(config.logging, "error", "mcp_request_error", {
        error: error instanceof Error ? error.message : String(error),
      });
      if (!res.headersSent) {
        sendJsonRpcError(res, 500, -32603, "Internal server error");
      } else if (!res.writableEnded && !res.destroyed) {
        res.destroy();
      }
    }
  });

  app.use((error: unknown, req: Request, res: Response, next: NextFunction) => {
    if (requestPath(req) !== "/mcp") return next(error);
    const status = (error as { status?: number })?.status === 413 ? 413 : 400;
    if (!res.headersSent) {
      sendJsonRpcError(res, status, -32700, "Invalid MCP request");
    } else {
      res.destroy();
    }
  });

  let closePromise: Promise<void> | undefined;
  return {
    app,
    config,
    bridge,
    close: () => {
      closePromise ??= (async () => {
        if (ownsBridge) {
          await bridge.close();
        }
        activityStore?.close();
        oauthProvider.close();
      })();
      return closePromise;
    },
  };
}

function isInitializePayload(body: unknown): boolean {
  if (Array.isArray(body)) {
    return body.some((item) => isInitializeMessage(item));
  }
  return isInitializeMessage(body);
}

function isInitializeMessage(msg: unknown): boolean {
  return Boolean(
    msg
      && typeof msg === "object"
      && (msg as { method?: unknown }).method === "initialize",
  );
}

function sendJsonRpcError(res: Response, status: number, code: number, message: string): void {
  res.status(status).json({
    jsonrpc: "2.0",
    error: { code, message },
    id: null,
  });
}

async function isMainModule(): Promise<boolean> {
  if (!process.argv[1]) return false;
  const modulePath = await realpath(fileURLToPath(import.meta.url));
  const entrypointPath = await realpath(process.argv[1]);
  return modulePath === entrypointPath;
}

if (await isMainModule()) {
  const { app, config, close } = await createServer();
  const httpServer = app.listen(config.listenPort, config.host, () => {
    console.log(`${config.serverName} listening on http://${config.host}:${config.listenPort}/mcp`);
    console.log(`public base url: ${config.publicBaseUrl}`);
    console.log(`agy binary: ${config.agy.bin}`);
    console.log(`agy workspace: ${config.agy.workspace}`);
    console.log("code mode: disabled (hardened)");
    console.log(`exposed agy tools: ${config.agy.exposedTools.join(", ")}`);
  });

  let shuttingDown = false;
  const handleShutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    void shutdownHttpServer(httpServer, close)
      .then(() => process.exit(0))
      .catch((error) => {
        console.error(`${config.serverName} shutdown failed`, error);
        process.exit(1);
      });
  };
  process.once("SIGINT", handleShutdown);
  process.once("SIGTERM", handleShutdown);
}

// Static client secrets are limited to unreserved characters, so form-urlencoding (RFC 6749 2.3.1)
// never changes them and both Basic styles (encoded or raw) carry the same value.
const STATIC_CLIENT_SECRET_RE = /^[A-Za-z0-9._~-]{32,}$/;

function validateHttpOAuthConfig(config: ServerConfig): void {
  const oauth = config.oauth;
  if (oauth.allowedRedirectUris.length === 0) {
    throw new Error("oauth.allowedRedirectUris must list the exact redirect URIs of the OAuth client");
  }
  if (!oauth.staticClient && !oauth.dynamicRegistration) {
    throw new Error("Configure oauth.staticClient or enable oauth.dynamicRegistration, or no client can connect");
  }
  if (oauth.staticClient && !STATIC_CLIENT_SECRET_RE.test(oauth.staticClient.clientSecret)) {
    throw new Error(
      "GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET must be at least 32 characters of [A-Za-z0-9._~-] when oauth.staticClient is configured",
    );
  }
}

function decodeFormComponent(value: string): string | undefined {
  try {
    return decodeURIComponent(value.replaceAll("+", " "));
  } catch {
    return undefined;
  }
}

function clientSecretBasicToPost(req: Request, res: Response, next: NextFunction): void {
  const header = req.header("authorization") ?? "";
  const match = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(header);
  if (!match || !req.body || typeof req.body !== "object") {
    next();
    return;
  }

  const decoded = Buffer.from(match[1]!, "base64").toString("utf8");
  const separator = decoded.indexOf(":");
  const clientId = separator > 0 ? decodeFormComponent(decoded.slice(0, separator)) : undefined;
  const clientSecret = separator > 0 ? decodeFormComponent(decoded.slice(separator + 1)) : undefined;
  if (clientId === undefined || clientSecret === undefined) {
    res.status(400).json({ error: "invalid_client", error_description: "Malformed Basic client credentials" });
    return;
  }

  if (req.body.client_id === undefined) req.body.client_id = clientId;
  if (req.body.client_id === clientId && req.body.client_secret === undefined) req.body.client_secret = clientSecret;
  next();
}
