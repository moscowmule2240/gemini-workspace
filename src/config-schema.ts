import * as z from "zod/v4";

export const GEMINI_WORKSPACE_CONFIG_VERSION = 1 as const;

export const GEMINI_WORKSPACE_CONFIG_SCHEMA_URL =
  "https://raw.githubusercontent.com/Waishnav/devspace/main/schema/v1/devspace.schema.json";

export const DEFAULT_AGY_EXPOSED_TOOLS = [
  "read_file",
  "write_file",
  "edit_file",
  "run_command",
  "manage_task",
] as const;

const NO_CONTROL_CHARS_RE = /^[^\x00-\x1f\x7f]+$/;

const serverConfigSchema = z.object({
  name: z.string().trim().min(1).max(64).regex(NO_CONTROL_CHARS_RE).default("workspace-mcp"),
  displayName: z.string().trim().min(1).max(64).regex(NO_CONTROL_CHARS_RE).default("Workspace MCP"),
  host: z.string().trim().min(1).default("127.0.0.1"),
  port: z.number().int().min(1).max(65_535).default(7676),
  publicBaseUrl: z.string().url().nullable().default(null),
  allowedHosts: z.array(z.string().trim().min(1)).default([]),
  trustProxy: z.union([z.boolean(), z.literal("loopback")]).default(false),
}).passthrough().prefault({});

const storageConfigSchema = z.object({
  stateDir: z.string().trim().min(1).default("~/.local/share/gemini-workspace"),
}).passthrough().prefault({});

const agyConfigSchema = z.object({
  bin: z.string().trim().min(1).optional(),
  workspace: z.string().trim().min(1).default("~"),
  agyHome: z.string().trim().min(1).optional(),
  modelId: z.string().trim().min(1).default("gemini-3.1-pro-preview"),
  wireProtocol: z.enum(["genai", "openai"]).default("genai"),
  holdMs: z.number().int().min(1_000).max(58_000).default(45_000),
  callTimeoutMs: z.number().int().min(5_000).max(120_000).default(50_000),
  maxTurnsPerSession: z.number().int().min(5).max(1_000).default(80),
  sessionIdleTtlMs: z.number().int().min(60_000).max(24 * 60 * 60_000).default(30 * 60_000),
  exposedTools: z.array(z.string().trim().min(1)).min(1).default([...DEFAULT_AGY_EXPOSED_TOOLS]),
}).passthrough().prefault({});

const skillsConfigSchema = z.object({
  enabled: z.boolean().default(true),
  // Explicit skill roots to scan; when empty, scans ~/.agents/skills, ~/.claude/skills, ~/.codex/skills, ~/.gemini-workspace/skills.
  paths: z.array(z.string().trim().min(1)).default([]),
  // Characters of the skill list; 0 disables the char cap (subject to the 64 KiB UTF-8 byte safety limit).
  maxPromptChars: z.number().int().min(0).default(4_500),
  // HTTP server only: attach the skills list to the first tool result of each session instead of initialize.instructions
  // (for clients like Gemini Web that truncate initialize.instructions at ~2,000 chars).
  attachToToolResult: z.boolean().default(false),
}).passthrough().prefault({});

const instructionsConfigSchema = z.object({
  // Replaces the opening sentence of the server instructions, which otherwise says the tools run on the owner's Mac.
  environment: z.string().trim().min(1).nullable().default(null),
  // HTTP server only: Markdown files attached, like a repository's AGENTS.md, to the first tool result of every session.
  globalFiles: z.array(z.string().trim().min(1).refine((value) => value.startsWith("/") && value.toLowerCase().endsWith(".md"),
    "Global instruction files must be absolute paths to .md files")).default([]),
}).passthrough().prefault({});

const codeModeConfigSchema = z.object({
  // Only the stdio server reads this; the HTTP server never mounts code mode.
  enabled: z.boolean().default(true),
}).passthrough().prefault({});

const uiConfigSchema = z.object({
  enabled: z.boolean().default(false),
}).passthrough().prefault({});

const activityConfigSchema = z.object({
  enabled: z.boolean().default(true),
  maxCalls: z.number().int().min(50).max(10_000).default(500),
}).passthrough().prefault({});

const loggingConfigSchema = z.object({
  level: z.enum(["silent", "error", "warn", "info", "debug"]).default("info"),
  format: z.enum(["json", "pretty"]).default("json"),
  requests: z.boolean().default(true),
  assets: z.boolean().default(false),
  toolCalls: z.boolean().default(true),
  shellCommands: z.boolean().default(false),
}).passthrough().prefault({});

const oauthConfigSchema = z.object({
  accessTokenTtlSeconds: z.number().int().positive().default(60 * 60),
  refreshTokenTtlSeconds: z.number().int().positive().default(30 * 24 * 60 * 60),
  refreshTokenGraceSeconds: z.number().int().min(0).max(600).default(300),
  scopes: z.array(z.string().trim().min(1)).min(1).default(["workspace-mcp"]),
  allowedResourceUrls: z.array(z.string().trim().url().refine((value) => {
    const url = URL.parse(value);
    return url !== null && (url.protocol === "https:"
      || (url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)));
  }, "Resource URLs must use HTTPS, or HTTP on localhost, 127.0.0.1, or [::1]"))
    .default([]),
  // Exact redirect URIs (normalized by URL), never host patterns: shared redirect hosts such as
  // oauth-redirect.googleusercontent.com serve other Google projects too.
  allowedRedirectUris: z.array(z.string().trim().url().refine((value) => URL.parse(value)?.protocol === "https:",
    "Redirect URIs must use HTTPS")).default([]),
  dynamicRegistration: z.boolean().default(false),
  maxDynamicClients: z.number().int().min(1).max(100).default(3),
  // The secret comes from GEMINI_WORKSPACE_OAUTH_CLIENT_SECRET, never from the config file.
  staticClient: z.object({ clientId: z.string().trim().min(1) }).nullable().default(null),
}).passthrough().prefault({});

/**
 * `.passthrough()` allows existing config.jsonc files written by
 * older Synrex/DevSpace versions (`node`, `cluster`, `workspaces`, `tools`, etc.)
 * to load without breaking.
 */
export const geminiWorkspaceConfigSchema = z.object({
  $schema: z.string().url().default(GEMINI_WORKSPACE_CONFIG_SCHEMA_URL),
  configVersion: z.literal(GEMINI_WORKSPACE_CONFIG_VERSION).default(GEMINI_WORKSPACE_CONFIG_VERSION),
  server: serverConfigSchema,
  storage: storageConfigSchema,
  agy: agyConfigSchema,
  skills: skillsConfigSchema,
  instructions: instructionsConfigSchema,
  codeMode: codeModeConfigSchema,
  ui: uiConfigSchema,
  activity: activityConfigSchema,
  logging: loggingConfigSchema,
  oauth: oauthConfigSchema,
}).passthrough();

export type GeminiWorkspaceConfig = z.output<typeof geminiWorkspaceConfigSchema>;
export type GeminiWorkspaceConfigInput = z.input<typeof geminiWorkspaceConfigSchema>;

export function defaultGeminiWorkspaceConfig(): GeminiWorkspaceConfig {
  return geminiWorkspaceConfigSchema.parse({ configVersion: GEMINI_WORKSPACE_CONFIG_VERSION });
}
