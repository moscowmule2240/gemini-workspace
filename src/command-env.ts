// Commands that the model runs must not see the server's own OAuth secrets (owner password,
// client secret). They run as the same user and could read them anyway; this keeps them out of
// `env` output that would otherwise flow back into the model's conversation.
const SERVER_SECRET_ENV_PREFIX = "GEMINI_WORKSPACE_OAUTH_";

export function commandBaseEnv(env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  return Object.fromEntries(
    Object.entries(env).filter(([key]) => !key.toUpperCase().startsWith(SERVER_SECRET_ENV_PREFIX)),
  );
}
