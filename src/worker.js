// ============================================================================
// Cloudflare Worker AI Gateway v3.7.0
// (Dynamic Routing + Anti-Ban + Claude Max OAuth + Admin CRUD + CF Auto-Deploy)
// ============================================================================

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
  "Access-Control-Allow-Headers": "*",
  "Access-Control-Expose-Headers": "*"
};

const CONFIG = {
  VERSION: "3.7.0",
  MAX_RETRY_KEYS_PER_UPSTREAM: 6,
  TRANSIENT_RETRIES: 2,
  RETRY_BASE_DELAY_MS: 400,
  CONNECT_TIMEOUT_MS: 30000,
  FIRST_CHUNK_TIMEOUT_MS: 50000,
  STREAM_IDLE_TIMEOUT_MS: 60000,
  HEARTBEAT_INTERVAL_MS: 15000,
  MODELS_TIMEOUT_MS: 6000,
  MODELS_CACHE_TTL_MS: 60000,
  STATE_SYNC_TTL_MS: 3000,
  MIN_AVAILABLE_TOKENS: 100,
  COOLDOWN_AUTH_OR_QUOTA_MS: 20 * 60 * 1000,
  COOLDOWN_RATE_LIMIT_DEFAULT_MS: 60 * 1000,
  COOLDOWN_TRANSIENT_BASE_MS: 25 * 1000,
  EWMA_ALPHA: 0.3,
  MAX_RECENT_LOGS: 100,
  RESPONSES_ONLY_UPSTREAMS: ["xingchiapi"],
  FORCE_STREAM_ON_RESPONSES_ONLY: true,
  DEFAULT_INSTRUCTIONS: "You are a helpful assistant.",
  DEFAULT_CODEX_UA: "codex_cli_rs/0.104.0 (Windows 10; x86_64)",
  DEFAULT_ORIGINATOR: "codex_cli_rs",
  CLAUDE_OAUTH_CLIENT_ID: "9d1c250a-e61b-44d9-88ed-5944d1962f5e",
  CLAUDE_OAUTH_TOKEN_URL: "https://console.anthropic.com/v1/oauth/token",
  CLAUDE_OAUTH_BETA: "oauth-2025-04-20,claude-code-20250219,interleaved-thinking-2025-05-14"
};

const GEMINI_DEFAULT_ANTIBAN = {
  minIntervalMs: 3500,
  jitterMs: 1500,
  maxRpmPerCookie: 6,
  maxRpdPerCookie: 120,
  failFastOnBusy: true,
  maxConcurrentQueue: 2,
  sessionTtlMs: 6 * 60 * 60 * 1000,
  reuseConversation: true,
  threadTtlMs: 30 * 60 * 1000,
  maxPromptChars: 48000,
  stripReasoning: false,
  cacheFaqTtlMs: 0,
  cooldownOn429Ms: 15 * 60 * 1000,
  cooldownOnAuthErrMs: 60 * 60 * 1000
};

const DEFAULT_ROUTING_CONFIG = {
  mode: "auto",
  onlyUpstream: "",
  modelOverrides: {}
};

const GEMINI_WEB_DEFAULT_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36";
const ALLOWED_CLIENT_UA_REGEX = /(codex|claude|cursor|kilo|cline|roo|opencode|trae|copilot|grok|qoder|hermes|zcode)/i;
const REASONING_MODEL_REGEX = /(^|\/)(o1|o3|o4|gpt-5|codex|deepseek-reasoner|deepseek-r1|qwq)/i;
const SANITIZE_400_REGEX = /(unsupported parameter|unknown parameter|not supported with this model|does not support|invalid_request_error|temperature|top_p|reasoning|max_tokens|max_completion_tokens|stream_options)/i;

let modelsCache = { expiresAt: 0, payload: null };
let localRrCounter = 0;
const localState = {
  syncedAt: 0,
  keyHealth: {},
  geminiDaily: { date: "", counts: {} },
  geminiCookies: {},
  claudeTokens: {},
  routing: { ...DEFAULT_ROUTING_CONFIG, modelOverrides: {} },
  stats: { requests: 0, success: 0, errors: 0, failovers: 0, inputTokens: 0, outputTokens: 0, cachedTokens: 0 },
  virtualKeys: {},
  logs: []
};

// ============================================================================
// MAIN WORKER FETCH HANDLER
// ============================================================================
export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS_HEADERS });

    const url = new URL(request.url);
    const rawPath = url.pathname.replace(/\/+$/, "") || "/";
    if (rawPath === "/admin" || rawPath.startsWith("/admin/")) return handleAdminRoute(request, env, url, rawPath);

    const subPath = normalizeSubPath(url.pathname);
    const configResult = parseUpstreamConfig(env.UPSTREAM_CONFIG);
    if (configResult.error) return jsonResponse({ error: { message: configResult.error, type: "config_error" } }, 500);
    const upstreamConfig = configResult.data;
    const modelAliases = parseModelAliases(env.MODEL_ALIASES);

    await syncLocalStateFromDO(env, false);

    if (subPath === "" || subPath === "v1" || subPath === "health") {
      return jsonResponse({
        status: "online",
        version: CONFIG.VERSION,
        colo: request.cf?.colo || "unknown",
        country: request.cf?.country || "unknown",
        auth_protected: Boolean(env.WORKER_AUTH_KEY),
        durable_object: Boolean(env.GATEWAY_STATE),
        kv_cache: Boolean(env.GATEWAY_KV),
        cf_auto_deploy: Boolean(env.CF_API_TOKEN && env.CF_ACCOUNT_ID && env.CF_SCRIPT_NAME),
        aliases_count: Object.keys(modelAliases).length,
        routing: localState.routing,
        upstreams: upstreamConfig.map((u) => ({
          name: u.name,
          apiType: resolveApiType(u),
          priority: u.priority ?? 100,
          keys_count: Array.isArray(u.keys) ? u.keys.length : 0,
          fallbacks: u.fallbackUpstreams || [],
          ...(resolveApiType(u) === "gemini-web" ? { relayEnabled: Boolean(u.relayUrl), antiBan: resolveGeminiAntiBan(u) } : {})
        })),
        endpoints: ["/v1/responses", "/v1/chat/completions", "/v1/messages", "/v1/models", "/admin"]
      });
    }

    const clientKey = extractClientApiKey(request);
    const authResult = await authenticateRequest(clientKey, env);
    if (!authResult.ok) return jsonResponse({ error: { message: authResult.message, type: authResult.type } }, authResult.status);

    if ((subPath === "models" || subPath.endsWith("/models")) && request.method === "GET") {
      return handleModelsRoute(request, env, ctx, url, upstreamConfig, modelAliases);
    }

    const isNativeResponsesRoute = subPath === "responses" || subPath === "v1/responses";
    const isChatCompletionsRoute = subPath === "chat/completions" || subPath === "v1/chat/completions";
    const isAnthropicRoute = subPath === "messages" || subPath.includes("anthropic");
    const httpMethod = request.method;

    let rawBodyText = "";
    let bodyJson = null;
    let requestedModel = "";
    let realModelName = "";
    let detectedUpstreamName = "";

    if (httpMethod !== "GET" && httpMethod !== "HEAD") {
      rawBodyText = await request.text();
      if (rawBodyText) {
        try {
          bodyJson = JSON.parse(rawBodyText);
          if (bodyJson.model) {
            requestedModel = String(bodyJson.model).trim();
            const resolvedAlias = resolveModelAlias(requestedModel, modelAliases);
            const upstreamMatch = resolvedAlias.match(/\((.*?)\)/);
            if (upstreamMatch && upstreamMatch[1]) detectedUpstreamName = upstreamMatch[1].trim();
            realModelName = resolvedAlias.replace(/\s*\(.*?\)/g, "").trim();
            bodyJson.model = realModelName;
          }
        } catch {
          bodyJson = null;
        }
      }
    }

    let activeRouting = localState.routing || DEFAULT_ROUTING_CONFIG;
    let rrIndex = 0;
    if (activeRouting.mode === "round_robin" && upstreamConfig.length > 1) {
      const rrRes = await getNextRoundRobinIndex(env);
      rrIndex = rrRes.index;
      if (rrRes.routing) activeRouting = rrRes.routing;
    }

    const candidateUpstreams = buildCandidateUpstreams(upstreamConfig, detectedUpstreamName, realModelName, activeRouting, rrIndex);
    const stickyHash = computeStickyHash(bodyJson, authResult.keyLabel);
    const clientStreamRequested = Boolean(bodyJson && bodyJson.stream);
    const includeUsage = Boolean(bodyJson?.stream_options?.include_usage);
    const reqStartTime = Date.now();

    const execResult = await executeAcrossUpstreams({
      candidateUpstreams, routing: activeRouting, subPath, urlSearch: url.search, httpMethod,
      incomingHeaders: request.headers, rawBodyText, bodyJson, realModelName,
      isNativeResponsesRoute, isChatCompletionsRoute, isAnthropicRoute,
      clientStreamRequested, clientKey, env, ctx, stickyHash
    });

    if (!execResult.ok) {
      recordRequestLog(env, ctx, {
        ts: Date.now(), model: realModelName || requestedModel || "unknown",
        upstream: execResult.lastUpstream || candidateUpstreams[0]?.name || "unknown",
        keyMask: execResult.lastKeyMask || "-", status: execResult.lastErrorResponse?.status || 502,
        ttfbMs: Date.now() - reqStartTime, inputTokens: 0, outputTokens: 0, cachedTokens: 0,
        mode: execResult.lastResponseMode || "error", failovers: execResult.failoverCount,
        client: authResult.keyLabel, error: execResult.errorSummary || "Upstream failed"
      });
      if (execResult.lastErrorResponse) {
        const errHeaders = new Headers(execResult.lastErrorResponse.headers);
        applyCors(errHeaders);
        return new Response(execResult.lastErrorResponse.body, { status: execResult.lastErrorResponse.status, headers: errHeaders });
      }
      return jsonResponse({
        error: { message: `Tất cả upstream đều thất bại cho '${realModelName}': ${execResult.errorSummary || "Unknown error"}`, type: "upstream_error" }
      }, 502);
    }

    const { response, peekedReader, upstreamAbortController, responseMode, activeUpstream, effectiveModel, keyId, keyMask, ttfbMs, failoverCount } = execResult;
    const resContentType = (response.headers.get("content-type") || "").toLowerCase();
    const isEventStream = resContentType.includes("text/event-stream");

    const onFinishUsage = (usage, finalError = null) => {
      recordRequestLog(env, ctx, {
        ts: Date.now(), model: effectiveModel || realModelName, upstream: activeUpstream.name, keyMask,
        status: finalError ? 502 : response.status, ttfbMs,
        inputTokens: usage?.inputTokens || 0, outputTokens: usage?.outputTokens || 0, cachedTokens: usage?.cachedTokens || 0,
        mode: responseMode, failovers: failoverCount, client: authResult.keyLabel, error: finalError || ""
      });
      if (finalError) {
        reportKeyOutcome(env, ctx, { keyId, upstream: activeUpstream.name, keyMask, ok: false, status: 502, error: finalError });
      }
    };

    const extraDebugHeaders = {
      "X-Gateway-Upstream": activeUpstream.name,
      "X-Gateway-Routing": activeRouting.mode,
      "X-Gateway-TTFB": `${ttfbMs}ms`,
      "X-Gateway-Failovers": String(failoverCount)
    };
    const cacheTag = response.headers.get("X-Gemini-Cache");
    if (cacheTag) extraDebugHeaders["X-Gemini-Cache"] = cacheTag;

    if (responseMode === "responses_sse_to_json") {
      const obj = isEventStream ? await collectResponsesFromSSE(peekedReader, effectiveModel, upstreamAbortController) : await response.json();
      onFinishUsage(extractResponsesUsage(obj));
      return jsonResponse(obj, isEventStream ? 200 : response.status, extraDebugHeaders);
    }
    if (responseMode === "responses_to_chat") {
      if (clientStreamRequested && isEventStream) {
        return streamResponsesToChatCompletions({ reader: peekedReader, abortController: upstreamAbortController, fallbackModel: effectiveModel, includeUsage, extraHeaders: extraDebugHeaders, onFinishUsage });
      }
      const respObj = isEventStream ? await collectResponsesFromSSE(peekedReader, effectiveModel, upstreamAbortController) : await response.json();
      onFinishUsage(extractResponsesUsage(respObj));
      return jsonResponse(convertResponsesJsonToChatCompletion(respObj, effectiveModel), response.status, extraDebugHeaders);
    }
    if (responseMode === "responses_to_anthropic") {
      if (clientStreamRequested && isEventStream) {
        return streamResponsesToAnthropic({ reader: peekedReader, abortController: upstreamAbortController, fallbackModel: effectiveModel, extraHeaders: extraDebugHeaders, onFinishUsage });
      }
      const respObj = isEventStream ? await collectResponsesFromSSE(peekedReader, effectiveModel, upstreamAbortController) : await response.json();
      onFinishUsage(extractResponsesUsage(respObj));
      return jsonResponse(convertResponsesJsonToAnthropic(respObj, effectiveModel), response.status, extraDebugHeaders);
    }
    if (responseMode === "chat_to_anthropic") {
      if (clientStreamRequested && isEventStream) {
        return streamChatCompletionsToAnthropic({ reader: peekedReader, abortController: upstreamAbortController, fallbackModel: effectiveModel, extraHeaders: extraDebugHeaders, onFinishUsage });
      }
      const chatObj = await response.json();
      onFinishUsage(extractChatUsage(chatObj));
      return jsonResponse(convertChatJsonToAnthropic(chatObj, effectiveModel), response.status, extraDebugHeaders);
    }
    if (responseMode === "anthropic_to_chat") {
      if (clientStreamRequested && isEventStream) {
        return streamAnthropicToChatCompletions({ reader: peekedReader, abortController: upstreamAbortController, fallbackModel: effectiveModel, includeUsage, extraHeaders: extraDebugHeaders, onFinishUsage });
      }
      const anthObj = await response.json();
      onFinishUsage(extractAnthropicUsage(anthObj));
      return jsonResponse(convertAnthropicJsonToChatCompletion(anthObj, effectiveModel), response.status, extraDebugHeaders);
    }
    if (responseMode === "anthropic_to_responses") {
      if (clientStreamRequested && isEventStream) {
        return streamAnthropicToResponses({ reader: peekedReader, abortController: upstreamAbortController, fallbackModel: effectiveModel, extraHeaders: extraDebugHeaders, onFinishUsage });
      }
      const anthObj = await response.json();
      onFinishUsage(extractAnthropicUsage(anthObj));
      return jsonResponse(convertAnthropicJsonToResponses(anthObj, effectiveModel), response.status, extraDebugHeaders);
    }
    if (isEventStream) {
      return passthroughSSEStream({ reader: peekedReader, abortController: upstreamAbortController, responseHeaders: response.headers, status: response.status, extraHeaders: extraDebugHeaders, onFinishUsage });
    }
    if (resContentType.includes("application/json")) {
      const clonedText = await response.clone().text().catch(() => "");
      try { onFinishUsage(clonedText ? extractAnyUsage(JSON.parse(clonedText)) : null); } catch { onFinishUsage(null); }
    } else {
      onFinishUsage(null);
    }
    return passthroughResponse(response, false, extraDebugHeaders);
  }
};

// ============================================================================
// CLAUDE MAX OAUTH TOKEN RESOLVER (AUTO-REFRESH VIA DURABLE OBJECT)
// ============================================================================
async function resolveClaudeOAuthAccessToken(env, ctx, keyId, rawStoredToken, forceRefresh = false) {
  const token = String(rawStoredToken || "").trim();
  if (!token) {
    return { ok: false, error: "Claude OAuth token rỗng" };
  }

  // Nếu là access token trực tiếp (sk-ant-oat01-...) hoặc API key (sk-ant-api...)
  if (!token.startsWith("sk-ant-ort01-")) {
    return { ok: true, accessToken: token, isRefreshable: false };
  }

  const cached = localState.claudeTokens?.[keyId];
  if (!forceRefresh && cached?.accessToken && cached.expiresAt && Date.now() < cached.expiresAt - 120000) {
    return { ok: true, accessToken: cached.accessToken, isRefreshable: true };
  }

  const stub = getDOStub(env);
  if (stub) {
    try {
      const r = await stub.fetch("https://do.internal/claude-oauth/get-token", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ keyId, refreshToken: token, forceRefresh })
      });
      const d = await r.json().catch(() => ({}));
      if (r.ok && d.ok && d.accessToken) {
        localState.claudeTokens[keyId] = {
          accessToken: d.accessToken,
          expiresAt: d.expiresAt || (Date.now() + 3600000),
          updatedAt: Date.now()
        };
        return { ok: true, accessToken: d.accessToken, isRefreshable: true };
      }
      return { ok: false, error: d.error || `Claude OAuth refresh failed (HTTP ${r.status})` };
    } catch (e) {
      return { ok: false, error: `DO claude-oauth error: ${e?.message || e}` };
    }
  }

  const refreshed = await exchangeClaudeRefreshToken(token);
  if (!refreshed.ok) return refreshed;
  localState.claudeTokens[keyId] = {
    accessToken: refreshed.accessToken,
    expiresAt: refreshed.expiresAt,
    updatedAt: Date.now()
  };
  return { ok: true, accessToken: refreshed.accessToken, isRefreshable: true };
}

async function exchangeClaudeRefreshToken(refreshToken) {
  try {
    const res = await fetch(CONFIG.CLAUDE_OAUTH_TOKEN_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "claude-cli/1.0.44 (external, cli)"
      },
      body: JSON.stringify({
        grant_type: "refresh_token",
        refresh_token: String(refreshToken || "").trim(),
        client_id: CONFIG.CLAUDE_OAUTH_CLIENT_ID
      })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.access_token) {
      const errMsg = data?.error_description || data?.error?.message || data?.error || `HTTP ${res.status}`;
      return { ok: false, error: `OAuth refresh lỗi: ${errMsg}` };
    }
    const expiresInSec = Number(data.expires_in || 28800);
    return {
      ok: true,
      accessToken: String(data.access_token).trim(),
      newRefreshToken: data.refresh_token ? String(data.refresh_token).trim() : "",
      expiresAt: Date.now() + expiresInSec * 1000
    };
  } catch (err) {
    return { ok: false, error: `Network OAuth refresh: ${err?.message || err}` };
  }
}

// ============================================================================
// CORE EXECUTION ENGINE
// ============================================================================
async function executeAcrossUpstreams(params) {
  const {
    candidateUpstreams, routing, subPath, urlSearch, httpMethod, incomingHeaders, rawBodyText, bodyJson,
    realModelName, isNativeResponsesRoute, isChatCompletionsRoute, isAnthropicRoute,
    clientStreamRequested, clientKey, env, ctx, stickyHash
  } = params;

  let lastErrorResponse = null, lastUpstream = "", lastKeyMask = "", lastResponseMode = "passthrough", errorSummary = "", failoverCount = 0;

  for (let uIdx = 0; uIdx < candidateUpstreams.length; uIdx++) {
    const upstream = candidateUpstreams[uIdx];
    const apiType = resolveApiType(upstream);
    const isGeminiWeb = apiType === "gemini-web";
    const isClaudeOAuth = apiType === "claude-oauth";
    const antiBan = isGeminiWeb ? resolveGeminiAntiBan(upstream) : null;
    const forceQueueGemini = isGeminiWeb && candidateUpstreams.length === 1;
    lastUpstream = upstream.name;

    let rawKeys = Array.isArray(upstream.keys) ? upstream.keys.filter(Boolean) : [];
    if (rawKeys.length === 0 && clientKey && !env.WORKER_AUTH_KEY) rawKeys = [clientKey];
    if (rawKeys.length === 0) { errorSummary = `Upstream '${upstream.name}' không có key/cookie`; continue; }

    const orderedKeys = selectOrderedKeys(upstream.name, rawKeys, stickyHash).slice(0, CONFIG.MAX_RETRY_KEYS_PER_UPSTREAM);
    if (orderedKeys.length === 0) continue;

    if (isGeminiWeb && uIdx + 1 < candidateUpstreams.length && orderedKeys.every((k) => k.isCoolingDown)) {
      errorSummary = "All gemini-web cookies cooling down -> fast failover";
      failoverCount++;
      continue;
    }

    const overrideModel = routing?.modelOverrides?.[upstream.name] || "";
    let effectiveModel = overrideModel || mapModelForUpstream(upstream, realModelName);
    if (!overrideModel && routing?.mode && routing.mode !== "auto" && !upstreamSupportsModel(upstream, realModelName) && Array.isArray(upstream.models) && upstream.models.length > 0) {
      effectiveModel = upstream.models[0];
    }

    const routePlan = buildUpstreamRequestPlan({
      upstream, subPath, httpMethod, rawBodyText, bodyJson, effectiveModel,
      isNativeResponsesRoute, isChatCompletionsRoute, isAnthropicRoute, clientStreamRequested, strictSanitize: false
    });

    lastResponseMode = routePlan.responseMode;
    const baseUrlClean = String(upstream.baseUrl || (isClaudeOAuth ? "https://api.anthropic.com/v1" : "")).replace(/\/+$/, "");
    let finalSearch = urlSearch;
    if (isClaudeOAuth && routePlan.targetSubPath === "messages") {
      const sp = new URLSearchParams(urlSearch);
      sp.set("beta", "true");
      finalSearch = `?${sp.toString()}`;
    }
    const targetUrl = `${baseUrlClean}/${routePlan.targetSubPath}${finalSearch}`;
    let bodyBuffer = routePlan.outgoingBodyText ? new TextEncoder().encode(routePlan.outgoingBodyText) : null;
    let didSanitizeRetry = false, transientCount = 0;
    const maxAttempts = isGeminiWeb ? orderedKeys.length : Math.max(orderedKeys.length, CONFIG.TRANSIENT_RETRIES + 1);

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const keyEntry = orderedKeys[attempt % orderedKeys.length];
      if (isGeminiWeb && keyEntry.isCoolingDown && uIdx + 1 < candidateUpstreams.length) break;

      lastKeyMask = keyEntry.keyMask;
      let effectiveApiKey = keyEntry.apiKey;
      let oauthInfo = null;

      if (isClaudeOAuth) {
        oauthInfo = await resolveClaudeOAuthAccessToken(env, ctx, keyEntry.keyId, keyEntry.apiKey, false);
        if (!oauthInfo.ok) {
          errorSummary = oauthInfo.error; failoverCount++;
          reportKeyOutcome(env, ctx, { keyId: keyEntry.keyId, upstream: upstream.name, keyMask: keyEntry.keyMask, ok: false, status: 401, cooldownMs: CONFIG.COOLDOWN_AUTH_OR_QUOTA_MS, error: oauthInfo.error });
          continue;
        }
        effectiveApiKey = oauthInfo.accessToken;
      }

      const upstreamHeaders = buildCleanHeaders(incomingHeaders, effectiveApiKey, bodyBuffer !== null, upstream);
      const attemptStart = Date.now();
      const abortController = new AbortController();
      const connectTimer = setTimeout(() => abortController.abort(new Error("Connect timeout")), CONFIG.CONNECT_TIMEOUT_MS);

      try {
        let res;
        if (isGeminiWeb) {
          let payloadForGWeb = bodyJson || {};
          if (routePlan.outgoingBodyText) { try { payloadForGWeb = JSON.parse(routePlan.outgoingBodyText); } catch {} }
          res = await callGeminiWebUpstream({ env, ctx, upstream, cookieStr: keyEntry.apiKey, keyId: keyEntry.keyId, model: effectiveModel, chatPayload: payloadForGWeb, signal: abortController.signal, forceQueue: forceQueueGemini });
        } else {
          res = await fetch(targetUrl, { method: httpMethod, headers: upstreamHeaders, body: bodyBuffer, redirect: "follow", signal: abortController.signal });
          if (isClaudeOAuth && res.status === 401 && oauthInfo?.isRefreshable) {
            await res.body?.cancel?.().catch(() => {});
            const reOauth = await resolveClaudeOAuthAccessToken(env, ctx, keyEntry.keyId, keyEntry.apiKey, true);
            if (reOauth.ok) {
              const retryHeaders = buildCleanHeaders(incomingHeaders, reOauth.accessToken, bodyBuffer !== null, upstream);
              res = await fetch(targetUrl, { method: httpMethod, headers: retryHeaders, body: bodyBuffer, redirect: "follow", signal: abortController.signal });
            }
          }
        }

        clearTimeout(connectTimer);
        const ttfbMs = Date.now() - attemptStart;

        if (res.ok) {
          const ct = (res.headers.get("content-type") || "").toLowerCase();
          if (ct.includes("application/json")) {
            const jsonCheck = await inspectJson200ForSoftError(res);
            if (jsonCheck.isSoftError) {
              lastErrorResponse = res; errorSummary = jsonCheck.reason; failoverCount++;
              reportKeyOutcome(env, ctx, { keyId: keyEntry.keyId, upstream: upstream.name, keyMask: keyEntry.keyMask, ok: false, status: 403, cooldownMs: isGeminiWeb ? antiBan.cooldownOnAuthErrMs : CONFIG.COOLDOWN_AUTH_OR_QUOTA_MS, error: jsonCheck.reason });
              continue;
            }
            reportKeyOutcome(env, ctx, { keyId: keyEntry.keyId, upstream: upstream.name, keyMask: keyEntry.keyMask, ok: true, ttfbMs });
            return { ok: true, response: res, peekedReader: null, upstreamAbortController: abortController, responseMode: routePlan.responseMode, activeUpstream: upstream, effectiveModel, keyId: keyEntry.keyId, keyMask: keyEntry.keyMask, ttfbMs, failoverCount };
          }
          if (ct.includes("text/event-stream") && res.body) {
            const peekResult = await peekFirstSSEChunk(res.body, abortController, CONFIG.FIRST_CHUNK_TIMEOUT_MS);
            if (!peekResult.ok) {
              abortController.abort(new Error(peekResult.error));
              errorSummary = `SSE fake-200 error: ${peekResult.error}`; failoverCount++;
              const isQuotaOrAuth = /(quota|insufficient|credit|balance|unauthorized|invalid_api_key|billing|cookie|snlm0e|oauth)/i.test(peekResult.error);
              const isRateLimit = /(rate_limit|429|too many|overloaded|sorry|captcha)/i.test(peekResult.error);
              const geminiTransientCd = isGeminiWeb ? Math.min(antiBan.cooldownOn429Ms, CONFIG.COOLDOWN_TRANSIENT_BASE_MS) : CONFIG.COOLDOWN_TRANSIENT_BASE_MS;
              const cdMs = isGeminiWeb ? (isQuotaOrAuth ? antiBan.cooldownOnAuthErrMs : isRateLimit ? antiBan.cooldownOn429Ms : geminiTransientCd) : (isQuotaOrAuth ? CONFIG.COOLDOWN_AUTH_OR_QUOTA_MS : isRateLimit ? CONFIG.COOLDOWN_RATE_LIMIT_DEFAULT_MS : CONFIG.COOLDOWN_TRANSIENT_BASE_MS);
              reportKeyOutcome(env, ctx, { keyId: keyEntry.keyId, upstream: upstream.name, keyMask: keyEntry.keyMask, ok: false, status: isQuotaOrAuth ? 403 : isRateLimit ? 429 : 502, cooldownMs: cdMs, error: peekResult.error });
              continue;
            }
            const totalTtfb = Date.now() - attemptStart;
            reportKeyOutcome(env, ctx, { keyId: keyEntry.keyId, upstream: upstream.name, keyMask: keyEntry.keyMask, ok: true, ttfbMs: totalTtfb });
            return { ok: true, response: res, peekedReader: peekResult.reader, upstreamAbortController: abortController, responseMode: routePlan.responseMode, activeUpstream: upstream, effectiveModel, keyId: keyEntry.keyId, keyMask: keyEntry.keyMask, ttfbMs: totalTtfb, failoverCount };
          }
          reportKeyOutcome(env, ctx, { keyId: keyEntry.keyId, upstream: upstream.name, keyMask: keyEntry.keyMask, ok: true, ttfbMs });
          return { ok: true, response: res, peekedReader: res.body ? res.body.getReader() : null, upstreamAbortController: abortController, responseMode: routePlan.responseMode, activeUpstream: upstream, effectiveModel, keyId: keyEntry.keyId, keyMask: keyEntry.keyMask, ttfbMs, failoverCount };
        }

        if (isGeminiWeb && res.headers.get("X-Gemini-Busy") === "1") {
          lastErrorResponse = res; errorSummary = "Gemini cookie busy -> failover"; failoverCount++;
          continue;
        }

        const softCap = isGeminiWeb ? res.headers.get("X-Gemini-Soft-Cap") : "";
        if (softCap) {
          lastErrorResponse = res; errorSummary = `Gemini anti-ban soft cap (${softCap})`; failoverCount++;
          reportKeyOutcome(env, ctx, { keyId: keyEntry.keyId, upstream: upstream.name, keyMask: keyEntry.keyMask, ok: false, status: 429, cooldownMs: softCap === "rpd" ? 30 * 60 * 1000 : 30 * 1000, error: `Anti-Ban cap (${softCap.toUpperCase()})` });
          continue;
        }

        lastErrorResponse = res;
        const errBodySnippet = await res.clone().text().then((t) => t.slice(0, 350)).catch(() => "");
        errorSummary = `HTTP ${res.status} (${upstream.name}): ${errBodySnippet.slice(0, 120)}`;

        if (res.status === 400 && !didSanitizeRetry && bodyJson && !isGeminiWeb && SANITIZE_400_REGEX.test(errBodySnippet)) {
          didSanitizeRetry = true;
          const sp = buildUpstreamRequestPlan({ upstream, subPath, httpMethod, rawBodyText, bodyJson, effectiveModel, isNativeResponsesRoute, isChatCompletionsRoute, isAnthropicRoute, clientStreamRequested, strictSanitize: true });
          bodyBuffer = sp.outgoingBodyText ? new TextEncoder().encode(sp.outgoingBodyText) : null;
          attempt--;
          continue;
        }

        if (res.status === 404) { failoverCount++; break; }
        if (res.status === 400 || res.status === 422) {
          if (isGeminiWeb && uIdx + 1 < candidateUpstreams.length) { failoverCount++; break; }
          return { ok: false, lastErrorResponse, lastUpstream, lastKeyMask, lastResponseMode, errorSummary, failoverCount };
        }
        if (res.status === 401 || res.status === 403) {
          failoverCount++;
          reportKeyOutcome(env, ctx, { keyId: keyEntry.keyId, upstream: upstream.name, keyMask: keyEntry.keyMask, ok: false, status: res.status, cooldownMs: isGeminiWeb ? antiBan.cooldownOnAuthErrMs : CONFIG.COOLDOWN_AUTH_OR_QUOTA_MS, error: errBodySnippet.slice(0, 100) || `HTTP ${res.status}` });
          if (attempt + 1 >= orderedKeys.length) break;
          continue;
        }
        if (res.status === 429) {
          failoverCount++;
          const retryAfterMs = isGeminiWeb ? antiBan.cooldownOn429Ms : (parseRetryAfterMs(res.headers.get("retry-after")) || CONFIG.COOLDOWN_RATE_LIMIT_DEFAULT_MS);
          reportKeyOutcome(env, ctx, { keyId: keyEntry.keyId, upstream: upstream.name, keyMask: keyEntry.keyMask, ok: false, status: 429, cooldownMs: retryAfterMs, error: errBodySnippet.slice(0, 100) || `HTTP 429 (${Math.round(retryAfterMs / 1000)}s)` });
          transientCount++;
          if (isGeminiWeb || attempt + 1 >= orderedKeys.length) {
            if (isGeminiWeb || uIdx + 1 < candidateUpstreams.length || transientCount > CONFIG.TRANSIENT_RETRIES) break;
            await sleep(Math.min(CONFIG.RETRY_BASE_DELAY_MS * Math.pow(2, transientCount), 3000));
          }
          continue;
        }
        if ([405, 408, 500, 502, 503, 504, 520, 522, 524, 529].includes(res.status)) {
          failoverCount++; transientCount++;
          const transientCd = isGeminiWeb ? Math.min(antiBan.cooldownOn429Ms, CONFIG.COOLDOWN_TRANSIENT_BASE_MS) : CONFIG.COOLDOWN_TRANSIENT_BASE_MS;
          reportKeyOutcome(env, ctx, { keyId: keyEntry.keyId, upstream: upstream.name, keyMask: keyEntry.keyMask, ok: false, status: res.status, cooldownMs: transientCd, error: `HTTP ${res.status}` });
          if (isGeminiWeb || attempt + 1 >= orderedKeys.length) {
            if (isGeminiWeb || uIdx + 1 < candidateUpstreams.length || transientCount > CONFIG.TRANSIENT_RETRIES) break;
            await sleep(Math.min(CONFIG.RETRY_BASE_DELAY_MS * Math.pow(2, transientCount - 1) + Math.floor(Math.random() * 200), 3500));
          }
          continue;
        }
        break;
      } catch (err) {
        clearTimeout(connectTimer);
        failoverCount++; transientCount++;
        const msg = err?.message || String(err);
        errorSummary = `Network/Timeout (${upstream.name}): ${msg}`;
        const netCd = isGeminiWeb ? Math.min(antiBan.cooldownOn429Ms, CONFIG.COOLDOWN_TRANSIENT_BASE_MS) : CONFIG.COOLDOWN_TRANSIENT_BASE_MS;
        reportKeyOutcome(env, ctx, { keyId: keyEntry.keyId, upstream: upstream.name, keyMask: keyEntry.keyMask, ok: false, status: 504, cooldownMs: netCd, error: msg.slice(0, 80) });
        if (isGeminiWeb || attempt + 1 >= orderedKeys.length) {
          if (isGeminiWeb || uIdx + 1 < candidateUpstreams.length || transientCount > CONFIG.TRANSIENT_RETRIES) break;
          await sleep(Math.min(CONFIG.RETRY_BASE_DELAY_MS * transientCount, 2500));
        }
      }
    }
  }
  return { ok: false, lastErrorResponse, lastUpstream, lastKeyMask, lastResponseMode, errorSummary, failoverCount };
}

// ============================================================================
// FIRST-CHUNK SSE PEEK
// ============================================================================
async function peekFirstSSEChunk(bodyStream, abortController, timeoutMs) {
  const reader = bodyStream.getReader();
  const decoder = new TextDecoder();
  const bufferedChunks = [];
  let textBuffer = "";
  const deadline = Date.now() + timeoutMs;

  try {
    while (true) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) { await reader.cancel().catch(() => {}); return { ok: false, error: "First-chunk SSE timeout" }; }
      const { done, value } = await readWithTimeout(reader, remaining);
      if (done) return bufferedChunks.length ? { ok: true, reader: createPrependedReader(bufferedChunks, reader) } : { ok: false, error: "Empty SSE stream" };
      bufferedChunks.push(value);
      textBuffer += decoder.decode(value, { stream: true });

      const lines = textBuffer.split("\n");
      for (let i = 0; i < lines.length - 1; i++) {
        const line = lines[i].trim();
        if (!line || line.startsWith(":") || line.startsWith("event:")) continue;
        if (line.startsWith("data:")) {
          const dataStr = line.slice(5).trim();
          if (!dataStr || dataStr === "[DONE]") return { ok: true, reader: createPrependedReader(bufferedChunks, reader) };
          try {
            const sseErr = detectSSEErrorPayload(JSON.parse(dataStr));
            if (sseErr) { await reader.cancel().catch(() => {}); return { ok: false, error: sseErr }; }
          } catch {}
          return { ok: true, reader: createPrependedReader(bufferedChunks, reader) };
        }
        if (line.startsWith("{")) {
          try {
            const sseErr = detectSSEErrorPayload(JSON.parse(line));
            if (sseErr) { await reader.cancel().catch(() => {}); return { ok: false, error: sseErr }; }
          } catch {}
        }
      }
      if (textBuffer.length > 65536) return { ok: true, reader: createPrependedReader(bufferedChunks, reader) };
    }
  } catch (err) {
    await reader.cancel().catch(() => {});
    return { ok: false, error: err?.message || "SSE peek read error" };
  }
}

function detectSSEErrorPayload(evt) {
  if (!evt || typeof evt !== "object") return null;
  if (evt.type === "error") return evt.error?.message || evt.message || "Upstream SSE error";
  if (evt.type === "response.failed") return evt.response?.error?.message || "Upstream response.failed";
  if (evt.error) return typeof evt.error === "string" ? evt.error : (evt.error.message || evt.error.code || "Upstream SSE error");
  if (evt.availableTokens !== undefined && evt.availableTokens < CONFIG.MIN_AVAILABLE_TOKENS) return `availableTokens too low (${evt.availableTokens})`;
  return null;
}

function createPrependedReader(initialChunks, underlyingReader) {
  let idx = 0;
  return {
    async read() { return idx < initialChunks.length ? { done: false, value: initialChunks[idx++] } : underlyingReader.read(); },
    async cancel(reason) { idx = initialChunks.length; return underlyingReader.cancel(reason); }
  };
}

async function inspectJson200ForSoftError(res) {
  try {
    const t = await res.clone().text();
    if (!t.startsWith("{")) return { isSoftError: false };
    const d = JSON.parse(t);
    if (d.availableTokens !== undefined && d.availableTokens < CONFIG.MIN_AVAILABLE_TOKENS) return { isSoftError: true, reason: `availableTokens=${d.availableTokens}` };
    const code = typeof d.error === "string" ? d.error : d.error?.code;
    const msg = typeof d.error === "string" ? d.error : d.error?.message;
    if (code === "insufficient_quota" || code === "QUOTA_EXCEEDED" || /insufficient_quota|quota_exceeded/i.test(String(msg || ""))) {
      return { isSoftError: true, reason: code || msg || "insufficient_quota" };
    }
  } catch {}
  return { isSoftError: false };
}

// ============================================================================
// ROUTING, ALIASING & PROTOCOL CONVERSION
// ============================================================================
function normalizeRoutingConfig(raw) {
  const mode = ["auto", "round_robin", "only"].includes(raw?.mode) ? raw.mode : "auto";
  const onlyUpstream = mode === "only" ? String(raw?.onlyUpstream || "").trim() : "";
  const modelOverrides = {};
  if (raw?.modelOverrides && typeof raw.modelOverrides === "object" && !Array.isArray(raw.modelOverrides)) {
    for (const [k, v] of Object.entries(raw.modelOverrides)) {
      const val = String(v || "").trim();
      if (k && val) modelOverrides[String(k)] = val;
    }
  }
  return { mode: (mode === "only" && !onlyUpstream) ? "auto" : mode, onlyUpstream, modelOverrides };
}

function buildUpstreamRequestPlan({ upstream, subPath, httpMethod, rawBodyText, bodyJson, effectiveModel, isNativeResponsesRoute, isChatCompletionsRoute, isAnthropicRoute, clientStreamRequested, strictSanitize }) {
  const apiType = resolveApiType(upstream);
  const isResponsesOnly = apiType === "responses";
  const isAnthropicNative = apiType === "anthropic" || apiType === "claude-oauth";
  const isGeminiWeb = apiType === "gemini-web";
  const useResponsesUpstream = !isGeminiWeb && !isAnthropicNative && (isNativeResponsesRoute || isResponsesOnly);
  const shouldStripSampling = Boolean(strictSanitize || upstream.stripSamplingParams || isResponsesOnly || REASONING_MODEL_REGEX.test(effectiveModel));

  let targetSubPath = subPath, responseMode = "passthrough", outgoingPayloadObj = null, outgoingBodyText = rawBodyText;
  if (bodyJson && httpMethod === "POST") {
    const clonedBody = { ...bodyJson, model: effectiveModel };
    if (isGeminiWeb) {
      targetSubPath = "chat/completions";
      responseMode = isAnthropicRoute ? "chat_to_anthropic" : "passthrough";
      outgoingPayloadObj = isAnthropicRoute ? convertAnthropicToOpenAIPayload(clonedBody, clientStreamRequested, false, false) : clonedBody;
    } else if (isAnthropicNative) {
      targetSubPath = "messages";
      if (isAnthropicRoute) {
        responseMode = "passthrough";
        if (apiType === "claude-oauth") {
          const claudeCodeSys = {
            type: "text",
            text: "You are Claude Code, Anthropic's official CLI for Claude."
          };
          let curSys = [];
          if (Array.isArray(clonedBody.system)) {
            curSys = clonedBody.system;
          } else if (typeof clonedBody.system === "string" && clonedBody.system.trim()) {
            curSys = [{ type: "text", text: clonedBody.system }];
          }
          const alreadyHasClaudeCode = curSys.some((b) =>
            String(b?.text || "").includes("You are Claude Code")
          );
          clonedBody.system = alreadyHasClaudeCode ? curSys : [claudeCodeSys, ...curSys];

          if (!clonedBody.metadata || typeof clonedBody.metadata !== "object") {
            clonedBody.metadata = {};
          }
          if (!clonedBody.metadata.user_id) {
            clonedBody.metadata.user_id = "user_0000000000000000000000000000000000000000000000000000000000000000_account__session_00000000-0000-0000-0000-000000000000";
          }
        }
        outgoingPayloadObj = clonedBody;
      } else if (isNativeResponsesRoute) {
        responseMode = "anthropic_to_responses";
        outgoingPayloadObj = convertResponsesToAnthropicPayload(clonedBody);
      } else {
        responseMode = "anthropic_to_chat";
        outgoingPayloadObj = convertOpenAIToAnthropicPayload(clonedBody, apiType === "claude-oauth");
      }
    }
    } else if (isNativeResponsesRoute) {
      targetSubPath = "responses";
      outgoingPayloadObj = normalizeNativeResponsesPayload(clonedBody, isResponsesOnly, shouldStripSampling, strictSanitize);
      if (isResponsesOnly && CONFIG.FORCE_STREAM_ON_RESPONSES_ONLY && !clientStreamRequested) { outgoingPayloadObj.stream = true; responseMode = "responses_sse_to_json"; }
    } else if (isChatCompletionsRoute && useResponsesUpstream) {
      targetSubPath = "responses"; responseMode = "responses_to_chat";
      outgoingPayloadObj = convertChatToResponsesPayload(clonedBody, isResponsesOnly, shouldStripSampling, strictSanitize);
      if (isResponsesOnly && CONFIG.FORCE_STREAM_ON_RESPONSES_ONLY && !clientStreamRequested) outgoingPayloadObj.stream = true;
    } else if (isAnthropicRoute && useResponsesUpstream) {
      targetSubPath = "responses"; responseMode = "responses_to_anthropic";
      outgoingPayloadObj = convertAnthropicToResponsesPayload(clonedBody, clientStreamRequested || (isResponsesOnly && CONFIG.FORCE_STREAM_ON_RESPONSES_ONLY), isResponsesOnly, shouldStripSampling, strictSanitize);
    } else if (isAnthropicRoute) {
      targetSubPath = "chat/completions"; responseMode = "chat_to_anthropic";
      outgoingPayloadObj = convertAnthropicToOpenAIPayload(clonedBody, clientStreamRequested, shouldStripSampling, strictSanitize);
    } else {
      outgoingPayloadObj = sanitizeGenericChatPayload(clonedBody, shouldStripSampling, strictSanitize);
    }
    if (outgoingPayloadObj) outgoingBodyText = JSON.stringify(outgoingPayloadObj);
  }
  return { targetSubPath, responseMode, outgoingBodyText };
}

function buildCandidateUpstreams(upstreamConfig, detectedName, realModelName, routing = DEFAULT_ROUTING_CONFIG, rrIndex = 0) {
  const r = normalizeRoutingConfig(routing);

  if (r.mode === "only" && r.onlyUpstream) {
    const target = upstreamConfig.find((u) => String(u.name || "").toLowerCase() === r.onlyUpstream.toLowerCase());
    if (target) return [target];
  }

  if (r.mode === "round_robin" && upstreamConfig.length > 1) {
    const sorted = [...upstreamConfig].sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100));
    const start = Math.abs(Number(rrIndex || 0)) % sorted.length;
    return [...sorted.slice(start), ...sorted.slice(0, start)];
  }

  const ordered = [], added = new Set();
  const pushUnique = (u) => { if (u && !added.has(u.name)) { added.add(u.name); ordered.push(u); } };
  let primary = detectedName ? upstreamConfig.find((u) => String(u.name || "").toLowerCase() === detectedName.toLowerCase()) : null;
  if (!primary && realModelName) primary = upstreamConfig.filter((u) => upstreamSupportsModel(u, realModelName)).sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100))[0] || null;
  if (!primary) primary = [...upstreamConfig].sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100))[0];
  pushUnique(primary);
  if (Array.isArray(primary?.fallbackUpstreams)) {
    for (const fb of primary.fallbackUpstreams) pushUnique(upstreamConfig.find((u) => String(u.name || "").toLowerCase() === String(fb).toLowerCase()));
  }
  if (realModelName) {
    for (const u of upstreamConfig.filter((u) => !added.has(u.name) && upstreamSupportsModel(u, realModelName)).sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100))) pushUnique(u);
  }
  return ordered;
}

function upstreamSupportsModel(u, modelName) {
  const lower = String(modelName || "").toLowerCase();
  if (!lower) return false;
  if (u.modelMap && typeof u.modelMap === "object" && Object.keys(u.modelMap).some((k) => k.toLowerCase() === lower)) return true;
  return Array.isArray(u.models) && u.models.some((m) => String(m).toLowerCase() === lower);
}

function mapModelForUpstream(upstream, modelName) {
  if (!modelName || !upstream?.modelMap || typeof upstream.modelMap !== "object") return modelName;
  if (upstream.modelMap[modelName]) return upstream.modelMap[modelName];
  const lower = modelName.toLowerCase();
  for (const [k, v] of Object.entries(upstream.modelMap)) if (k.toLowerCase() === lower) return v;
  return modelName;
}

function resolveApiType(u) {
  if (!u) return "chat";
  if (u.apiType) return String(u.apiType).toLowerCase();
  return CONFIG.RESPONSES_ONLY_UPSTREAMS.includes(String(u.name || "").toLowerCase()) ? "responses" : "chat";
}
function resolveGeminiAntiBan(u) { return { ...GEMINI_DEFAULT_ANTIBAN, ...(u?.antiBan || {}) }; }
function parseModelAliases(s) {
  if (!s) return {};
  try { const p = JSON.parse(String(s).replace(/[\u201C\u201D]/g, '"').trim()); return p && typeof p === "object" && !Array.isArray(p) ? p : {}; } catch { return {}; }
}
function resolveModelAlias(m, aliases) {
  if (!m || !aliases) return m;
  if (aliases[m]) return String(aliases[m]);
  const lower = m.toLowerCase();
  for (const [k, v] of Object.entries(aliases)) if (k.toLowerCase() === lower) return String(v);
  return m;
}

function selectOrderedKeys(upstreamName, rawKeys, stickyHash) {
  const now = Date.now();
  const entries = rawKeys.map((apiKey) => {
    const keyId = makeKeyId(upstreamName, apiKey);
    const h = localState.keyHealth[keyId] || {};
    const cooldownUntil = h.cooldownUntil || 0;
    return { apiKey, keyId, keyMask: maskApiKey(apiKey), isCoolingDown: cooldownUntil > now, cooldownUntil, ewmaTtfb: h.ewmaTtfbMs || 1500 };
  });
  const healthy = entries.filter((e) => !e.isCoolingDown);
  const cooling = entries.filter((e) => e.isCoolingDown).sort((a, b) => a.cooldownUntil - b.cooldownUntil);
  if (healthy.length > 1) {
    const idx = stickyHash % healthy.length;
    return [healthy[idx], ...healthy.filter((_, i) => i !== idx).sort((a, b) => a.ewmaTtfb - b.ewmaTtfb), ...cooling];
  }
  return [...healthy, ...cooling];
}

function computeStickyHash(bodyJson, fallbackSeed) {
  if (!bodyJson || typeof bodyJson !== "object") return fnv1aHash(fallbackSeed || "default");
  if (bodyJson.prompt_cache_key) return fnv1aHash(String(bodyJson.prompt_cache_key));
  if (bodyJson.user) return fnv1aHash(String(bodyJson.user));
  let seed = String(bodyJson.model || "");
  if (bodyJson.instructions) seed += "|" + String(bodyJson.instructions).slice(0, 512);
  else if (bodyJson.system) seed += "|" + extractPlainText(bodyJson.system).slice(0, 512);
  const msgs = Array.isArray(bodyJson.messages) ? bodyJson.messages : Array.isArray(bodyJson.input) ? bodyJson.input : [];
  for (let i = 0; i < Math.min(msgs.length, 3); i++) {
    const m = msgs[i];
    if (m && (m.role === "system" || m.role === "developer" || m.role === "user")) seed += "|" + extractPlainText(m.content).slice(0, 512);
  }
  return fnv1aHash(seed || fallbackSeed || "default");
}

function fnv1aHash(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); }
  return h >>> 0;
}
function makeKeyId(u, k) { return `${u}:${fnv1aHash(`${u}|${k}`).toString(16)}`; }
function maskApiKey(k) { const s = String(k || ""); return s.length <= 12 ? "***" : `${s.slice(0, 10)}...${s.slice(-4)}`; }
function getTodayVN() { return new Date(Date.now() + 7 * 3600 * 1000).toISOString().slice(0, 10); }
function parseRetryAfterMs(val) {
  if (!val) return 0;
  const secs = Number(val);
  if (!Number.isNaN(secs) && secs > 0) return Math.min(secs * 1000, 600000);
  const ms = Date.parse(val);
  return !Number.isNaN(ms) && ms > Date.now() ? Math.min(ms - Date.now(), 600000) : 0;
}

// ============================================================================
// PAYLOAD CONVERTERS (OPENAI <-> RESPONSES <-> ANTHROPIC / CLAUDE MAX)
// ============================================================================
function mapThinkingBudgetToEffort(b) { const n = Number(b || 0); return n >= 16000 ? "high" : n >= 4000 ? "medium" : "low"; }
function mapEffortToThinkingBudget(e) { const s = String(e || "").toLowerCase(); return s === "high" ? 16000 : s === "medium" ? 8000 : 2048; }
function stripUnsupportedParams(p, stripSampling, strict) {
  if (stripSampling) { delete p.temperature; delete p.top_p; delete p.presence_penalty; delete p.frequency_penalty; delete p.logprobs; delete p.top_logprobs; }
  if (strict) { delete p.temperature; delete p.top_p; delete p.presence_penalty; delete p.frequency_penalty; delete p.reasoning; delete p.reasoning_effort; delete p.stream_options; delete p.parallel_tool_calls; }
  return p;
}
function sanitizeGenericChatPayload(body, stripSampling, strict) {
  const p = { ...body };
  if (p.thinking && !p.reasoning_effort && !strict) { if (p.thinking.type === "enabled") p.reasoning_effort = mapThinkingBudgetToEffort(p.thinking.budget_tokens); delete p.thinking; }
  return stripUnsupportedParams(p, stripSampling, strict);
}

function convertOpenAIToAnthropicPayload(chat, isClaudeOAuth = false) {
  const sysBlocks = [];
  if (isClaudeOAuth) sysBlocks.push({ type: "text", text: "You are Claude Code, Anthropic's official CLI for Claude." });
  const messages = [];

  for (const msg of chat.messages || []) {
    if (msg.role === "system" || msg.role === "developer") {
      const t = extractPlainText(msg.content);
      if (t) sysBlocks.push({ type: "text", text: t });
      continue;
    }
    if (msg.role === "tool") {
      const block = { type: "tool_result", tool_use_id: msg.tool_call_id || `toolu_${Math.random().toString(36).slice(2, 10)}`, content: typeof msg.content === "string" ? msg.content : JSON.stringify(msg.content ?? "") };
      const last = messages[messages.length - 1];
      if (last && last.role === "user" && Array.isArray(last.content)) last.content.push(block);
      else messages.push({ role: "user", content: [block] });
      continue;
    }
    if (msg.role === "assistant") {
      const blocks = [];
      const t = extractPlainText(msg.content);
      if (t) blocks.push({ type: "text", text: t });
      if (Array.isArray(msg.tool_calls)) {
        for (const tc of msg.tool_calls) {
          let inp = {};
          try { inp = typeof tc.function?.arguments === "string" ? JSON.parse(tc.function.arguments || "{}") : (tc.function?.arguments || {}); } catch {}
          blocks.push({ type: "tool_use", id: tc.id || `toolu_${Math.random().toString(36).slice(2, 10)}`, name: tc.function?.name || tc.name || "", input: inp });
        }
      }
      if (blocks.length) messages.push({ role: "assistant", content: blocks });
      continue;
    }
    const blocks = [];
    if (Array.isArray(msg.content)) {
      for (const p of msg.content) {
        if (p.type === "text" && p.text) blocks.push({ type: "text", text: p.text });
        else if (p.type === "image_url") {
          const u = typeof p.image_url === "string" ? p.image_url : p.image_url?.url || "";
          const m = u.match(/^data:([^;]+);base64,(.+)$/);
          if (m) blocks.push({ type: "image", source: { type: "base64", media_type: m[1], data: m[2] } });
          else if (u) blocks.push({ type: "image", source: { type: "url", url: u } });
        }
      }
    } else if (msg.content !== undefined && msg.content !== null) {
      blocks.push({ type: "text", text: String(msg.content) });
    }
    if (!blocks.length) blocks.push({ type: "text", text: " " });
    const last = messages[messages.length - 1];
    if (last && last.role === "user" && Array.isArray(last.content)) last.content.push(...blocks);
    else messages.push({ role: "user", content: blocks });
  }

  const maxTokens = Number(chat.max_completion_tokens ?? chat.max_tokens ?? 16384);
  const p = {
    model: chat.model,
    max_tokens: maxTokens,
    messages: messages.length ? messages : [{ role: "user", content: [{ type: "text", text: "Hello" }] }],
    stream: Boolean(chat.stream)
  };
  if (sysBlocks.length) p.system = sysBlocks;
  if (chat.thinking) {
    p.thinking = chat.thinking;
    delete p.temperature;
  } else if (chat.reasoning_effort) {
    const budget = mapEffortToThinkingBudget(chat.reasoning_effort);
    p.thinking = { type: "enabled", budget_tokens: Math.min(budget, Math.max(1024, maxTokens - 1024)) };
  } else {
    if (chat.temperature !== undefined) p.temperature = chat.temperature;
    if (chat.top_p !== undefined) p.top_p = chat.top_p;
  }
  if (Array.isArray(chat.stop) && chat.stop.length) p.stop_sequences = chat.stop;
  else if (typeof chat.stop === "string" && chat.stop) p.stop_sequences = [chat.stop];
  if (Array.isArray(chat.tools) && chat.tools.length) {
    p.tools = chat.tools.map((t) => {
      const fn = t.type === "function" && t.function ? t.function : t;
      return { name: fn.name, description: fn.description || "", input_schema: fn.parameters || { type: "object", properties: {} } };
    });
  }
  if (chat.tool_choice !== undefined) {
    if (chat.tool_choice === "auto") p.tool_choice = { type: "auto" };
    else if (chat.tool_choice === "required") p.tool_choice = { type: "any" };
    else if (chat.tool_choice === "none") delete p.tools;
    else if (typeof chat.tool_choice === "object" && chat.tool_choice?.function?.name) p.tool_choice = { type: "tool", name: chat.tool_choice.function.name };
  }
  return p;
}

function convertResponsesToAnthropicPayload(respBody) {
  const messages = [];
  if (typeof respBody.input === "string") {
    messages.push({ role: "user", content: respBody.input });
  } else if (Array.isArray(respBody.input)) {
    for (const it of respBody.input) {
      if (it.type === "message") messages.push({ role: it.role === "assistant" ? "assistant" : "user", content: extractPlainText(it.content) });
      else if (it.type === "function_call") messages.push({ role: "assistant", content: "", tool_calls: [{ id: it.call_id, type: "function", function: { name: it.name, arguments: it.arguments } }] });
      else if (it.type === "function_call_output") messages.push({ role: "tool", tool_call_id: it.call_id, content: it.output });
    }
  }
  return convertOpenAIToAnthropicPayload({
    model: respBody.model,
    messages: [{ role: "system", content: respBody.instructions || "" }, ...messages],
    max_tokens: respBody.max_output_tokens || 16384,
    stream: Boolean(respBody.stream),
    tools: respBody.tools
  }, true);
}

function normalizeNativeResponsesPayload(body, strictCodex, stripSampling, strict) {
  const p = { ...body };
  if (strictCodex) {
    if (p.store === undefined) p.store = false;
    if (!p.instructions) p.instructions = CONFIG.DEFAULT_INSTRUCTIONS;
    if (typeof p.input === "string") p.input = [{ type: "message", role: "user", content: [{ type: "input_text", text: p.input }] }];
  }
  return stripUnsupportedParams(p, stripSampling, strict);
}
function convertChatToResponsesPayload(chat, strictCodex, stripSampling, strict) {
  const instructionsParts = [], input = [];
  for (const msg of chat.messages || []) {
    if (msg.role === "system" || msg.role === "developer") { const t = extractPlainText(msg.content); if (t) instructionsParts.push(t); continue; }
    if (msg.role === "tool") { input.push({ type: "function_call_output", call_id: msg.tool_call_id || `call_${Math.random().toString(36).slice(2, 10)}`, output: typeof msg.content === "string" ? msg.content : JSON.stringify(msg.content ?? "") }); continue; }
    if (msg.role === "assistant") {
      const t = extractPlainText(msg.content);
      if (t) input.push({ type: "message", role: "assistant", content: [{ type: "output_text", text: t }] });
      if (Array.isArray(msg.tool_calls)) {
        for (const tc of msg.tool_calls) input.push({ type: "function_call", call_id: tc.id || `call_${Math.random().toString(36).slice(2, 10)}`, name: tc.function?.name || tc.name || "", arguments: typeof tc.function?.arguments === "string" ? tc.function.arguments : JSON.stringify(tc.function?.arguments || {}) });
      }
      continue;
    }
    if (Array.isArray(msg.content)) {
      input.push({ type: "message", role: "user", content: msg.content.map((p) => p.type === "text" ? { type: "input_text", text: p.text || "" } : p.type === "image_url" ? { type: "input_image", image_url: typeof p.image_url === "string" ? p.image_url : p.image_url?.url } : { type: "input_text", text: JSON.stringify(p) }) });
    } else {
      input.push({ type: "message", role: "user", content: [{ type: "input_text", text: String(msg.content ?? "") }] });
    }
  }
  const p = { model: chat.model, input: input.length ? input : [{ type: "message", role: "user", content: [{ type: "input_text", text: "" }] }], stream: Boolean(chat.stream) };
  if (strictCodex) { p.store = false; p.instructions = instructionsParts.join("\n\n") || CONFIG.DEFAULT_INSTRUCTIONS; }
  else if (instructionsParts.length) p.instructions = instructionsParts.join("\n\n");
  if (chat.temperature !== undefined) p.temperature = chat.temperature;
  if (chat.top_p !== undefined) p.top_p = chat.top_p;
  const maxOut = chat.max_completion_tokens ?? chat.max_tokens;
  if (maxOut !== undefined && maxOut !== null) p.max_output_tokens = maxOut;
  if (Array.isArray(chat.tools) && chat.tools.length) p.tools = chat.tools.map((t) => t.type === "function" && t.function ? { type: "function", name: t.function.name, description: t.function.description, parameters: t.function.parameters } : t);
  if (chat.tool_choice !== undefined) p.tool_choice = (typeof chat.tool_choice === "object" && chat.tool_choice?.function?.name) ? { type: "function", name: chat.tool_choice.function.name } : chat.tool_choice;
  if (chat.reasoning !== undefined) p.reasoning = chat.reasoning;
  else if (chat.reasoning_effort !== undefined) p.reasoning = { effort: chat.reasoning_effort, summary: "auto" };
  return stripUnsupportedParams(p, stripSampling, strict);
}
function convertAnthropicToResponsesPayload(anth, stream, strictCodex, stripSampling, strict) {
  const input = [];
  for (const msg of anth.messages || []) {
    const role = msg.role === "assistant" ? "assistant" : "user";
    if (typeof msg.content === "string") { input.push({ type: "message", role, content: [{ type: role === "assistant" ? "output_text" : "input_text", text: msg.content }] }); continue; }
    if (Array.isArray(msg.content)) {
      const parts = [];
      const flush = () => { if (parts.length) { input.push({ type: "message", role, content: [...parts] }); parts.length = 0; } };
      for (const b of msg.content) {
        if (b.type === "text" && b.text) parts.push({ type: role === "assistant" ? "output_text" : "input_text", text: b.text });
        else if (b.type === "image" && b.source) { const u = b.source.type === "base64" ? `data:${b.source.media_type || "image/png"};base64,${b.source.data}` : b.source.url; if (u) parts.push({ type: "input_image", image_url: u }); }
        else if (b.type === "tool_use") { flush(); input.push({ type: "function_call", call_id: b.id || `call_${Math.random().toString(36).slice(2, 10)}`, name: b.name || "", arguments: typeof b.input === "string" ? b.input : JSON.stringify(b.input || {}) }); }
        else if (b.type === "tool_result") { flush(); input.push({ type: "function_call_output", call_id: b.tool_use_id || `call_${Math.random().toString(36).slice(2, 10)}`, output: extractPlainText(b.content) }); }
      }
      flush();
    }
  }
  const p = { model: anth.model, input: input.length ? input : [{ type: "message", role: "user", content: [{ type: "input_text", text: "" }] }], stream: Boolean(stream) };
  const sysText = extractPlainText(anth.system);
  if (strictCodex) { p.store = false; p.instructions = sysText || CONFIG.DEFAULT_INSTRUCTIONS; } else if (sysText) p.instructions = sysText;
  if (anth.temperature !== undefined) p.temperature = anth.temperature;
  if (anth.top_p !== undefined) p.top_p = anth.top_p;
  if (anth.max_tokens !== undefined) p.max_output_tokens = anth.max_tokens;
  if (anth.thinking?.type === "enabled") p.reasoning = { effort: mapThinkingBudgetToEffort(anth.thinking.budget_tokens), summary: "auto" };
  if (Array.isArray(anth.tools) && anth.tools.length) p.tools = anth.tools.map((t) => ({ type: "function", name: t.name, description: t.description || "", parameters: t.input_schema || { type: "object", properties: {} } }));
  if (anth.tool_choice) {
    if (anth.tool_choice.type === "auto") p.tool_choice = "auto";
    else if (anth.tool_choice.type === "any") p.tool_choice = "required";
    else if (anth.tool_choice.type === "none") p.tool_choice = "none";
    else if (anth.tool_choice.type === "tool" && anth.tool_choice.name) p.tool_choice = { type: "function", name: anth.tool_choice.name };
  }
  return stripUnsupportedParams(p, stripSampling, strict);
}
function convertAnthropicToOpenAIPayload(anth, stream, stripSampling, strict) {
  const messages = [];
  const sysText = extractPlainText(anth.system);
  if (sysText) messages.push({ role: "system", content: sysText });
  for (const msg of anth.messages || []) {
    if (typeof msg.content === "string") { messages.push({ role: msg.role, content: msg.content }); continue; }
    if (Array.isArray(msg.content)) {
      const parts = [], tcs = [], trs = []; let hasImg = false;
      for (const b of msg.content) {
        if (b.type === "text" && b.text) parts.push({ type: "text", text: b.text });
        else if (b.type === "image" && b.source) { hasImg = true; const u = b.source.type === "base64" ? `data:${b.source.media_type || "image/png"};base64,${b.source.data}` : b.source.url; if (u) parts.push({ type: "image_url", image_url: { url: u } }); }
        else if (b.type === "tool_use") tcs.push({ id: b.id || `call_${Math.random().toString(36).slice(2, 10)}`, type: "function", function: { name: b.name || "", arguments: typeof b.input === "string" ? b.input : JSON.stringify(b.input || {}) } });
        else if (b.type === "tool_result") trs.push({ role: "tool", tool_call_id: b.tool_use_id || "", content: extractPlainText(b.content) });
      }
      if (parts.length || tcs.length) {
        const m = { role: msg.role, content: parts.length === 0 ? null : hasImg ? parts : parts.map((x) => x.text).join("\n") };
        if (tcs.length) m.tool_calls = tcs;
        messages.push(m);
      }
      messages.push(...trs);
    }
  }
  const p = { model: anth.model, messages, stream: Boolean(stream) };
  if (stream && !strict) p.stream_options = { include_usage: true };
  if (anth.temperature !== undefined) p.temperature = anth.temperature;
  if (anth.top_p !== undefined) p.top_p = anth.top_p;
  if (anth.max_tokens !== undefined) p.max_tokens = anth.max_tokens;
  if (Array.isArray(anth.stop_sequences) && anth.stop_sequences.length) p.stop = anth.stop_sequences;
  if (anth.thinking?.type === "enabled") p.reasoning_effort = mapThinkingBudgetToEffort(anth.thinking.budget_tokens);
  if (Array.isArray(anth.tools) && anth.tools.length) p.tools = anth.tools.map((t) => ({ type: "function", function: { name: t.name, description: t.description || "", parameters: t.input_schema || { type: "object", properties: {} } } }));
  if (anth.tool_choice) {
    if (anth.tool_choice.type === "auto") p.tool_choice = "auto";
    else if (anth.tool_choice.type === "any") p.tool_choice = "required";
    else if (anth.tool_choice.type === "none") p.tool_choice = "none";
    else if (anth.tool_choice.type === "tool" && anth.tool_choice.name) p.tool_choice = { type: "function", function: { name: anth.tool_choice.name } };
  }
  return stripUnsupportedParams(p, stripSampling, strict);
}

// ============================================================================
// STREAMING & JSON CONVERTERS
// ============================================================================
function createManagedSSEResponse({ reader, abortController, headers, status = 200, processor }) {
  const encoder = new TextEncoder();
  let closed = false, lastWriteAt = Date.now(), heartbeatTimer = null;
  const stream = new ReadableStream({
    async start(controller) {
      const safeEnqueue = (v) => { if (closed) return; try { controller.enqueue(typeof v === "string" ? encoder.encode(v) : v); lastWriteAt = Date.now(); } catch { closed = true; } };
      const safeClose = () => { if (closed) return; closed = true; if (heartbeatTimer) clearInterval(heartbeatTimer); try { controller.close(); } catch {} };
      heartbeatTimer = setInterval(() => { if (closed) { clearInterval(heartbeatTimer); return; } if (Date.now() - lastWriteAt >= CONFIG.HEARTBEAT_INTERVAL_MS) safeEnqueue(": keep-alive\n\n"); }, 5000);
      try { await processor({ reader, safeEnqueue, isClosed: () => closed, readNext: () => readWithTimeout(reader, CONFIG.STREAM_IDLE_TIMEOUT_MS) }); } catch (e) { if (!closed) console.error("[StreamError]", e?.message || e); } finally { safeClose(); }
    },
    async cancel() {
      closed = true; if (heartbeatTimer) clearInterval(heartbeatTimer);
      try { abortController?.abort(new Error("Client disconnected")); } catch {}
      try { await reader?.cancel(); } catch {}
    }
  });
  return new Response(stream, { status, headers });
}

function passthroughSSEStream({ reader, abortController, responseHeaders, status, extraHeaders, onFinishUsage }) {
  const headers = new Headers(responseHeaders);
  applyCors(headers);
  for (const [k, v] of Object.entries(extraHeaders || {})) headers.set(k, v);
  headers.set("Cache-Control", "no-cache, no-transform"); headers.set("Connection", "keep-alive");
  return createManagedSSEResponse({
    reader, abortController, headers, status,
    processor: async ({ safeEnqueue, isClosed, readNext }) => {
      const decoder = new TextDecoder();
      let spy = "", usage = null, streamErr = null;
      try {
        while (!isClosed()) {
          const { done, value } = await readNext();
          if (done) break;
          safeEnqueue(value);
          spy += decoder.decode(value, { stream: true });
          const lines = spy.split("\n"); spy = lines.pop() || "";
          for (const raw of lines) {
            const line = raw.trim();
            if (!line.startsWith("data:")) continue;
            const d = line.slice(5).trim();
            if (d && d !== "[DONE]" && d.includes('"usage"')) {
              try { const u = extractAnyUsage(JSON.parse(d)); if (u && (u.inputTokens || u.outputTokens)) usage = u; } catch {}
            }
          }
        }
      } catch (e) { streamErr = e?.message || "Stream idle timeout"; } finally { onFinishUsage(usage, streamErr); }
    }
  });
}

function streamAnthropicToChatCompletions({ reader, abortController, fallbackModel, includeUsage, extraHeaders, onFinishUsage }) {
  const headers = new Headers({ "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache, no-transform", "Connection": "keep-alive", ...extraHeaders });
  applyCors(headers);
  return createManagedSSEResponse({
    reader, abortController, headers,
    processor: async ({ safeEnqueue, isClosed, readNext }) => {
      const decoder = new TextDecoder();
      const chatId = `chatcmpl_${Date.now()}`, created = Math.floor(Date.now() / 1000);
      let model = fallbackModel, buffer = "", hasToolCall = false, sentFinish = false, inTok = 0, outTok = 0, cacheTok = 0, streamErr = null, nextToolIndex = 0;
      const toolIdxMap = new Map();
      const sendChunk = (delta, finishReason = null, usage = null) => {
        const chunk = { id: chatId, object: "chat.completion.chunk", created, model, choices: delta !== null ? [{ index: 0, delta, finish_reason: finishReason }] : [] };
        if (usage) chunk.usage = usage;
        safeEnqueue(`data: ${JSON.stringify(chunk)}\n\n`);
      };
      try {
        while (!isClosed()) {
          const { done, value } = await readNext();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split("\n"); buffer = lines.pop() || "";
          for (const raw of lines) {
            const line = raw.trim();
            if (!line.startsWith("data:")) continue;
            const d = line.slice(5).trim();
            if (!d || d === "[DONE]") continue;
            let evt; try { evt = JSON.parse(d); } catch { continue; }
            if (evt.type === "message_start" && evt.message) {
              if (evt.message.model) model = evt.message.model;
              const u = evt.message.usage || {};
              inTok = u.input_tokens || 0;
              cacheTok = (u.cache_read_input_tokens || 0) + (u.cache_creation_input_tokens || 0);
            } else if (evt.type === "content_block_start" && evt.content_block?.type === "tool_use") {
              hasToolCall = true;
              const idx = nextToolIndex++;
              toolIdxMap.set(evt.index, idx);
              sendChunk({ tool_calls: [{ index: idx, id: evt.content_block.id || `call_${idx}`, type: "function", function: { name: evt.content_block.name || "", arguments: "" } }] });
            } else if (evt.type === "content_block_delta" && evt.delta) {
              if (evt.delta.type === "text_delta" && evt.delta.text) sendChunk({ content: evt.delta.text });
              else if (evt.delta.type === "thinking_delta" && evt.delta.thinking) sendChunk({ reasoning_content: evt.delta.thinking });
              else if (evt.delta.type === "input_json_delta" && evt.delta.partial_json) {
                sendChunk({ tool_calls: [{ index: toolIdxMap.get(evt.index) ?? 0, function: { arguments: evt.delta.partial_json } }] });
              }
            } else if (evt.type === "message_delta") {
              if (evt.usage?.output_tokens) outTok = evt.usage.output_tokens;
              const sr = evt.delta?.stop_reason;
              sentFinish = true;
              sendChunk({}, sr === "tool_use" ? "tool_calls" : sr === "max_tokens" ? "length" : (hasToolCall ? "tool_calls" : "stop"));
            } else if (evt.type === "error") {
              streamErr = evt.error?.message || "Anthropic stream error";
              sendChunk({ content: `\n[Error: ${streamErr}]` }, "stop"); sentFinish = true;
            }
          }
        }
        if (!isClosed()) {
          if (!sentFinish) sendChunk({}, hasToolCall ? "tool_calls" : "stop");
          if (includeUsage) sendChunk(null, null, { prompt_tokens: inTok, completion_tokens: outTok, total_tokens: inTok + outTok, prompt_tokens_details: { cached_tokens: cacheTok } });
          safeEnqueue("data: [DONE]\n\n");
        }
      } catch (e) {
        streamErr = e?.message || "Stream interrupted";
        if (!isClosed()) { sendChunk({ content: `\n[Gateway Stream Error: ${streamErr}]` }, "stop"); safeEnqueue("data: [DONE]\n\n"); }
      } finally { onFinishUsage({ inputTokens: inTok, outputTokens: outTok, cachedTokens: cacheTok }, streamErr); }
    }
  });
}

function streamAnthropicToResponses({ reader, abortController, fallbackModel, extraHeaders, onFinishUsage }) {
  const headers = new Headers({ "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache, no-transform", "Connection": "keep-alive", ...extraHeaders });
  applyCors(headers);
  return createManagedSSEResponse({
    reader, abortController, headers,
    processor: async ({ safeEnqueue, isClosed, readNext }) => {
      const decoder = new TextDecoder();
      const respId = `resp_${Date.now()}`;
      let model = fallbackModel, buffer = "", fullText = "", inTok = 0, outTok = 0, cacheTok = 0, streamErr = null;
      const sendEvt = (obj) => safeEnqueue(`event: ${obj.type}\ndata: ${JSON.stringify(obj)}\n\n`);
      try {
        sendEvt({ type: "response.created", response: { id: respId, object: "response", status: "in_progress", model } });
        while (!isClosed()) {
          const { done, value } = await readNext();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split("\n"); buffer = lines.pop() || "";
          for (const raw of lines) {
            const line = raw.trim();
            if (!line.startsWith("data:")) continue;
            const d = line.slice(5).trim();
            if (!d || d === "[DONE]") continue;
            let evt; try { evt = JSON.parse(d); } catch { continue; }
            if (evt.type === "message_start" && evt.message) { if (evt.message.model) model = evt.message.model; inTok = evt.message.usage?.input_tokens || 0; cacheTok = evt.message.usage?.cache_read_input_tokens || 0; }
            else if (evt.type === "content_block_delta" && evt.delta?.type === "text_delta" && evt.delta.text) { fullText += evt.delta.text; sendEvt({ type: "response.output_text.delta", delta: evt.delta.text }); }
            else if (evt.type === "content_block_delta" && evt.delta?.type === "thinking_delta" && evt.delta.thinking) { sendEvt({ type: "response.reasoning_summary_text.delta", delta: evt.delta.thinking }); }
            else if (evt.type === "message_delta" && evt.usage?.output_tokens) outTok = evt.usage.output_tokens;
          }
        }
        if (!isClosed()) {
          sendEvt({ type: "response.completed", response: { id: respId, object: "response", status: "completed", model, output_text: fullText, output: [{ type: "message", role: "assistant", content: [{ type: "output_text", text: fullText }] }], usage: { input_tokens: inTok, output_tokens: outTok, total_tokens: inTok + outTok, input_tokens_details: { cached_tokens: cacheTok } } } });
        }
      } catch (e) { streamErr = e?.message || "Stream interrupted"; }
      finally { onFinishUsage({ inputTokens: inTok, outputTokens: outTok, cachedTokens: cacheTok }, streamErr); }
    }
  });
}

function convertAnthropicJsonToChatCompletion(anth, fallbackModel) {
  const contentParts = [], reasonParts = [], toolCalls = [];
  for (const b of anth.content || []) {
    if (b.type === "text" && b.text) contentParts.push(b.text);
    else if (b.type === "thinking" && b.thinking) reasonParts.push(b.thinking);
    else if (b.type === "tool_use") toolCalls.push({ id: b.id || `call_${toolCalls.length}`, type: "function", function: { name: b.name || "", arguments: JSON.stringify(b.input || {}) } });
  }
  const msg = { role: "assistant", content: contentParts.join("") || (toolCalls.length ? null : "") };
  if (reasonParts.length) msg.reasoning_content = reasonParts.join("\n");
  if (toolCalls.length) msg.tool_calls = toolCalls;
  const u = extractAnthropicUsage(anth);
  return {
    id: anth.id || `chatcmpl_${Date.now()}`,
    object: "chat.completion",
    created: Math.floor(Date.now() / 1000),
    model: anth.model || fallbackModel,
    choices: [{ index: 0, message: msg, finish_reason: toolCalls.length ? "tool_calls" : anth.stop_reason === "max_tokens" ? "length" : "stop" }],
    usage: { prompt_tokens: u.inputTokens, completion_tokens: u.outputTokens, total_tokens: u.inputTokens + u.outputTokens, prompt_tokens_details: { cached_tokens: u.cachedTokens } }
  };
}

function convertAnthropicJsonToResponses(anth, fallbackModel) {
  const output = []; let fullText = "";
  for (const b of anth.content || []) {
    if (b.type === "thinking" && b.thinking) output.push({ type: "reasoning", summary: [{ type: "summary_text", text: b.thinking }] });
    else if (b.type === "text" && b.text) { fullText += b.text; output.push({ type: "message", role: "assistant", content: [{ type: "output_text", text: b.text }] }); }
    else if (b.type === "tool_use") output.push({ type: "function_call", id: b.id, call_id: b.id, name: b.name, arguments: JSON.stringify(b.input || {}) });
  }
  const u = extractAnthropicUsage(anth);
  return { id: anth.id || `resp_${Date.now()}`, object: "response", created_at: Math.floor(Date.now() / 1000), status: "completed", model: anth.model || fallbackModel, output_text: fullText, output, usage: { input_tokens: u.inputTokens, output_tokens: u.outputTokens, total_tokens: u.inputTokens + u.outputTokens } };
}

function streamResponsesToChatCompletions({ reader, abortController, fallbackModel, includeUsage, extraHeaders, onFinishUsage }) {
  const headers = new Headers({ "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache, no-transform", "Connection": "keep-alive", ...extraHeaders });
  applyCors(headers);
  return createManagedSSEResponse({
    reader, abortController, headers,
    processor: async ({ safeEnqueue, isClosed, readNext }) => {
      const decoder = new TextDecoder();
      const chatId = `chatcmpl_${Date.now()}`, created = Math.floor(Date.now() / 1000);
      let model = fallbackModel, buffer = "", hasToolCall = false, sentFinish = false, finalUsage = null, ledgerUsage = null, streamErr = null, nextToolIndex = 0;
      const toolIdxMap = new Map();
      const sendChunk = (delta, finishReason = null, usage = null) => {
        const chunk = { id: chatId, object: "chat.completion.chunk", created, model, choices: delta !== null ? [{ index: 0, delta, finish_reason: finishReason }] : [] };
        if (usage) chunk.usage = usage;
        safeEnqueue(`data: ${JSON.stringify(chunk)}\n\n`);
      };
      try {
        while (!isClosed()) {
          const { done, value } = await readNext();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split("\n"); buffer = lines.pop() || "";
          for (const raw of lines) {
            const line = raw.trim();
            if (!line.startsWith("data:")) continue;
            const d = line.slice(5).trim();
            if (!d || d === "[DONE]") continue;
            let evt; try { evt = JSON.parse(d); } catch { continue; }
            if (evt.response?.model) model = evt.response.model;
            if (evt.type === "response.output_text.delta" && evt.delta) sendChunk({ content: evt.delta });
            else if ((evt.type === "response.reasoning_summary_text.delta" || evt.type === "response.reasoning_text.delta") && evt.delta) sendChunk({ reasoning_content: evt.delta });
            else if (evt.type === "response.output_item.added" && evt.item?.type === "function_call") {
              hasToolCall = true; const idx = nextToolIndex++; toolIdxMap.set(evt.item.id || evt.item.call_id, idx);
              sendChunk({ tool_calls: [{ index: idx, id: evt.item.call_id || evt.item.id || `call_${idx}`, type: "function", function: { name: evt.item.name || "", arguments: "" } }] });
            } else if (evt.type === "response.function_call_arguments.delta" && evt.delta) {
              sendChunk({ tool_calls: [{ index: toolIdxMap.get(evt.item_id) ?? 0, function: { arguments: evt.delta } }] });
            } else if (evt.type === "response.completed" || evt.type === "response.incomplete") {
              if (evt.response?.usage) {
                ledgerUsage = extractResponsesUsage(evt.response);
                finalUsage = { prompt_tokens: ledgerUsage.inputTokens, completion_tokens: ledgerUsage.outputTokens, total_tokens: ledgerUsage.inputTokens + ledgerUsage.outputTokens, prompt_tokens_details: { cached_tokens: ledgerUsage.cachedTokens } };
              }
              sentFinish = true;
              sendChunk({}, evt.type === "response.incomplete" ? "length" : (hasToolCall ? "tool_calls" : "stop"));
            } else if (evt.type === "response.failed" || evt.type === "error") {
              streamErr = evt.response?.error?.message || evt.error?.message || "Upstream failed";
              sendChunk({ content: `\n[Error: ${streamErr}]` }, "stop"); sentFinish = true;
            }
          }
        }
        if (!isClosed()) {
          if (!sentFinish) sendChunk({}, hasToolCall ? "tool_calls" : "stop");
          if (includeUsage && finalUsage) sendChunk(null, null, finalUsage);
          safeEnqueue("data: [DONE]\n\n");
        }
      } catch (e) {
        streamErr = e?.message || "Stream interrupted";
        if (!isClosed()) { sendChunk({ content: `\n[Gateway Stream Error: ${streamErr}]` }, "stop"); safeEnqueue("data: [DONE]\n\n"); }
      } finally { onFinishUsage(ledgerUsage, streamErr); }
    }
  });
}

function streamResponsesToAnthropic({ reader, abortController, fallbackModel, extraHeaders, onFinishUsage }) {
  const headers = new Headers({ "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache, no-transform", "Connection": "keep-alive", ...extraHeaders });
  applyCors(headers);
  return createManagedSSEResponse({
    reader, abortController, headers,
    processor: async ({ safeEnqueue, isClosed, readNext }) => {
      const decoder = new TextDecoder();
      const msgId = `msg_${Date.now()}`, pendingTools = new Map();
      let buffer = "", idx = -1, type = null, activeToolId = null, hasToolUse = false, stopReason = "end_turn", inTok = 0, outTok = 0, cacheTok = 0, streamErr = null;
      const emit = (e, d) => safeEnqueue(`event: ${e}\ndata: ${JSON.stringify(d)}\n\n`);
      const closeBlock = () => { if (idx >= 0 && type !== null) { emit("content_block_stop", { type: "content_block_stop", index: idx }); type = null; activeToolId = null; } };
      try {
        emit("message_start", { type: "message_start", message: { id: msgId, type: "message", role: "assistant", content: [], model: fallbackModel, stop_reason: null, stop_sequence: null, usage: { input_tokens: 0, output_tokens: 0 } } });
        while (!isClosed()) {
          const { done, value } = await readNext();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split("\n"); buffer = lines.pop() || "";
          for (const raw of lines) {
            const line = raw.trim();
            if (!line.startsWith("data:")) continue;
            const d = line.slice(5).trim();
            if (!d || d === "[DONE]") continue;
            let evt; try { evt = JSON.parse(d); } catch { continue; }
            if ((evt.type === "response.reasoning_summary_text.delta" || evt.type === "response.reasoning_text.delta") && evt.delta) {
              if (type !== "thinking") { closeBlock(); idx++; type = "thinking"; emit("content_block_start", { type: "content_block_start", index: idx, content_block: { type: "thinking", thinking: "" } }); }
              emit("content_block_delta", { type: "content_block_delta", index: idx, delta: { type: "thinking_delta", thinking: evt.delta } });
            } else if (evt.type === "response.output_text.delta" && evt.delta) {
              if (type !== "text") { closeBlock(); idx++; type = "text"; emit("content_block_start", { type: "content_block_start", index: idx, content_block: { type: "text", text: "" } }); }
              emit("content_block_delta", { type: "content_block_delta", index: idx, delta: { type: "text_delta", text: evt.delta } });
            } else if (evt.type === "response.output_item.added" && evt.item?.type === "function_call") {
              hasToolUse = true;
              const itemId = evt.item.id || evt.item.call_id || `fc_${Date.now()}_${idx}`, callId = evt.item.call_id || evt.item.id || `toolu_${Date.now()}`, name = evt.item.name || "";
              if (type === "tool_use" && activeToolId && activeToolId !== itemId) pendingTools.set(itemId, { id: callId, name, args: "" });
              else { closeBlock(); idx++; type = "tool_use"; activeToolId = itemId; emit("content_block_start", { type: "content_block_start", index: idx, content_block: { type: "tool_use", id: callId, name, input: {} } }); }
            } else if (evt.type === "response.function_call_arguments.delta" && evt.delta) {
              if (type === "tool_use" && (!evt.item_id || evt.item_id === activeToolId)) emit("content_block_delta", { type: "content_block_delta", index: idx, delta: { type: "input_json_delta", partial_json: evt.delta } });
              else if (evt.item_id && pendingTools.has(evt.item_id)) pendingTools.get(evt.item_id).args += evt.delta;
            } else if (evt.type === "response.output_item.done" && evt.item?.type === "function_call") {
              if ((evt.item.id || evt.item.call_id) === activeToolId) closeBlock();
            } else if (evt.type === "response.completed" || evt.type === "response.incomplete") {
              const u = extractResponsesUsage(evt.response); inTok = u.inputTokens; outTok = u.outputTokens; cacheTok = u.cachedTokens;
              if (evt.type === "response.incomplete") stopReason = "max_tokens";
            } else if (evt.type === "response.failed" || evt.type === "error") {
              streamErr = evt.response?.error?.message || evt.error?.message || "Upstream failed";
              emit("error", { type: "error", error: { type: "api_error", message: streamErr } }); return;
            }
          }
        }
        if (!isClosed()) {
          closeBlock();
          for (const [, t] of pendingTools.entries()) {
            idx++; emit("content_block_start", { type: "content_block_start", index: idx, content_block: { type: "tool_use", id: t.id, name: t.name, input: {} } });
            if (t.args) emit("content_block_delta", { type: "content_block_delta", index: idx, delta: { type: "input_json_delta", partial_json: t.args } });
            emit("content_block_stop", { type: "content_block_stop", index: idx });
          }
          if (idx < 0) { emit("content_block_start", { type: "content_block_start", index: 0, content_block: { type: "text", text: "" } }); emit("content_block_stop", { type: "content_block_stop", index: 0 }); }
          emit("message_delta", { type: "message_delta", delta: { stop_reason: hasToolUse ? "tool_use" : stopReason, stop_sequence: null }, usage: { input_tokens: inTok, output_tokens: outTok, cache_read_input_tokens: cacheTok } });
          emit("message_stop", { type: "message_stop" });
        }
      } catch (e) { streamErr = e?.message || "Stream interrupted"; if (!isClosed()) emit("error", { type: "error", error: { type: "api_error", message: streamErr } }); }
      finally { onFinishUsage({ inputTokens: inTok, outputTokens: outTok, cachedTokens: cacheTok }, streamErr); }
    }
  });
}

function streamChatCompletionsToAnthropic({ reader, abortController, fallbackModel, extraHeaders, onFinishUsage }) {
  const headers = new Headers({ "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache, no-transform", "Connection": "keep-alive", ...extraHeaders });
  applyCors(headers);
  return createManagedSSEResponse({
    reader, abortController, headers,
    processor: async ({ safeEnqueue, isClosed, readNext }) => {
      const decoder = new TextDecoder();
      const msgId = `msg_${Date.now()}`, openAITools = new Map();
      let buffer = "", idx = -1, type = null, activeIdx = null, hasToolUse = false, finishReason = "end_turn", inTok = 0, outTok = 0, cacheTok = 0, streamErr = null;
      const emit = (e, d) => safeEnqueue(`event: ${e}\ndata: ${JSON.stringify(d)}\n\n`);
      const closeBlock = () => { if (idx >= 0 && type !== null) { emit("content_block_stop", { type: "content_block_stop", index: idx }); type = null; activeIdx = null; } };
      try {
        emit("message_start", { type: "message_start", message: { id: msgId, type: "message", role: "assistant", content: [], model: fallbackModel, stop_reason: null, stop_sequence: null, usage: { input_tokens: 0, output_tokens: 0 } } });
        while (!isClosed()) {
          const { done, value } = await readNext();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split("\n"); buffer = lines.pop() || "";
          for (const raw of lines) {
            const line = raw.trim();
            if (!line.startsWith("data:")) continue;
            const d = line.slice(5).trim();
            if (!d || d === "[DONE]") continue;
            let p; try { p = JSON.parse(d); } catch { continue; }
            if (p.error) { streamErr = p.error.message || String(p.error); emit("error", { type: "error", error: { type: "api_error", message: streamErr } }); return; }
            if (p.usage) { const u = extractChatUsage(p); inTok = u.inputTokens || inTok; outTok = u.outputTokens || outTok; cacheTok = u.cachedTokens || cacheTok; }
            const ch = p.choices?.[0]; if (!ch) continue;
            const dl = ch.delta || {};
            const rDelta = dl.reasoning_content || dl.reasoning;
            if (rDelta) {
              if (type !== "thinking") { closeBlock(); idx++; type = "thinking"; emit("content_block_start", { type: "content_block_start", index: idx, content_block: { type: "thinking", thinking: "" } }); }
              emit("content_block_delta", { type: "content_block_delta", index: idx, delta: { type: "thinking_delta", thinking: rDelta } });
            }
            if (dl.content) {
              if (type !== "text") { closeBlock(); idx++; type = "text"; emit("content_block_start", { type: "content_block_start", index: idx, content_block: { type: "text", text: "" } }); }
              emit("content_block_delta", { type: "content_block_delta", index: idx, delta: { type: "text_delta", text: dl.content } });
            }
            if (Array.isArray(dl.tool_calls)) {
              hasToolUse = true;
              for (const tc of dl.tool_calls) {
                const ti = tc.index ?? 0;
                if (!openAITools.has(ti)) {
                  const id = tc.id || `toolu_${Date.now()}_${ti}`, name = tc.function?.name || "";
                  if (type !== "tool_use") {
                    closeBlock(); idx++; type = "tool_use"; activeIdx = ti;
                    openAITools.set(ti, { id, name, args: "", emitted: true });
                    emit("content_block_start", { type: "content_block_start", index: idx, content_block: { type: "tool_use", id, name, input: {} } });
                  } else if (activeIdx !== ti) openAITools.set(ti, { id, name, args: "", emitted: false });
                }
                const ac = tc.function?.arguments;
                if (ac) {
                  const entry = openAITools.get(ti);
                  if (entry.emitted && activeIdx === ti) emit("content_block_delta", { type: "content_block_delta", index: idx, delta: { type: "input_json_delta", partial_json: ac } });
                  else entry.args += ac;
                }
              }
            }
            if (ch.finish_reason) finishReason = ch.finish_reason === "tool_calls" ? "tool_use" : ch.finish_reason === "length" ? "max_tokens" : "end_turn";
          }
        }
        if (!isClosed()) {
          closeBlock();
          for (const [, e] of openAITools.entries()) {
            if (e.emitted) continue;
            idx++; emit("content_block_start", { type: "content_block_start", index: idx, content_block: { type: "tool_use", id: e.id, name: e.name, input: {} } });
            if (e.args) emit("content_block_delta", { type: "content_block_delta", index: idx, delta: { type: "input_json_delta", partial_json: e.args } });
            emit("content_block_stop", { type: "content_block_stop", index: idx });
          }
          if (idx < 0) { emit("content_block_start", { type: "content_block_start", index: 0, content_block: { type: "text", text: "" } }); emit("content_block_stop", { type: "content_block_stop", index: 0 }); }
          emit("message_delta", { type: "message_delta", delta: { stop_reason: hasToolUse ? "tool_use" : finishReason, stop_sequence: null }, usage: { input_tokens: inTok, output_tokens: outTok, cache_read_input_tokens: cacheTok } });
          emit("message_stop", { type: "message_stop" });
        }
      } catch (e) { streamErr = e?.message || "Stream interrupted"; if (!isClosed()) emit("error", { type: "error", error: { type: "api_error", message: streamErr } }); }
      finally { onFinishUsage({ inputTokens: inTok, outputTokens: outTok, cachedTokens: cacheTok }, streamErr); }
    }
  });
}

async function collectResponsesFromSSE(reader, fallbackModel, abortController) {
  const decoder = new TextDecoder();
  let buffer = "", completed = null, accText = "", accReason = "", model = fallbackModel;
  const calls = new Map();
  try {
    while (true) {
      const { done, value } = await readWithTimeout(reader, CONFIG.STREAM_IDLE_TIMEOUT_MS);
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split("\n"); buffer = lines.pop() || "";
      for (const raw of lines) {
        const line = raw.trim();
        if (!line.startsWith("data:")) continue;
        const d = line.slice(5).trim();
        if (!d || d === "[DONE]") continue;
        let evt; try { evt = JSON.parse(d); } catch { continue; }
        if (evt.response?.model) model = evt.response.model;
        if ((evt.type === "response.completed" || evt.type === "response.incomplete") && evt.response) completed = evt.response;
        else if (evt.type === "response.output_text.delta" && evt.delta) accText += evt.delta;
        else if ((evt.type === "response.reasoning_summary_text.delta" || evt.type === "response.reasoning_text.delta") && evt.delta) accReason += evt.delta;
        else if (evt.type === "response.output_item.added" && evt.item?.type === "function_call") calls.set(evt.item.id || evt.item.call_id, { type: "function_call", id: evt.item.id, call_id: evt.item.call_id || evt.item.id, name: evt.item.name || "", arguments: evt.item.arguments || "" });
        else if (evt.type === "response.function_call_arguments.delta" && evt.delta) { const e = calls.get(evt.item_id); if (e) e.arguments += evt.delta; }
        else if (evt.type === "response.output_item.done" && evt.item?.type === "function_call") calls.set(evt.item.id || evt.item.call_id, evt.item);
      }
    }
  } catch (e) { abortController?.abort(e); }
  if (completed) {
    const out = Array.isArray(completed.output) ? completed.output : [];
    const hasText = out.some((it) => it?.type === "message" && Array.isArray(it.content) && it.content.some((c) => c && (c.type === "output_text" || c.type === "text") && c.text));
    const hasCalls = out.some((it) => it?.type === "function_call");
    if (!hasText && accText) out.push({ type: "message", role: "assistant", content: [{ type: "output_text", text: accText }] });
    if (!hasCalls) for (const c of calls.values()) out.push(c);
    completed.output = out;
    if (typeof completed.output_text !== "string" && accText) completed.output_text = accText;
    return completed;
  }
  const output = [];
  if (accReason) output.push({ type: "reasoning", summary: [{ type: "summary_text", text: accReason }] });
  if (accText) output.push({ type: "message", role: "assistant", content: [{ type: "output_text", text: accText }] });
  for (const c of calls.values()) output.push(c);
  return { id: `resp_${Date.now()}`, object: "response", created_at: Math.floor(Date.now() / 1000), status: "completed", model, output_text: accText, output, usage: { input_tokens: 0, output_tokens: 0, total_tokens: 0 } };
}

function convertResponsesJsonToChatCompletion(data, fallbackModel) {
  let contentText = typeof data.output_text === "string" ? data.output_text : "";
  const reasonParts = [], toolCalls = [];
  if (Array.isArray(data.output)) {
    const textParts = [];
    for (const item of data.output) {
      if (!item) continue;
      if (item.type === "reasoning" && Array.isArray(item.summary)) {
        for (const s of item.summary) if (s?.text) reasonParts.push(s.text);
      } else if (item.type === "message" && Array.isArray(item.content)) {
        for (const c of item.content) if (c && (c.type === "output_text" || c.type === "text")) textParts.push(c.text || "");
      } else if (item.type === "function_call") {
        toolCalls.push({ id: item.call_id || item.id || `call_${toolCalls.length}`, type: "function", function: { name: item.name || "", arguments: typeof item.arguments === "string" ? item.arguments : JSON.stringify(item.arguments || {}) } });
      }
    }
    if (!contentText && textParts.length) contentText = textParts.join("");
  }
  const msg = { role: "assistant", content: contentText || (toolCalls.length ? null : "") };
  if (reasonParts.length) msg.reasoning_content = reasonParts.join("\n");
  if (toolCalls.length) msg.tool_calls = toolCalls;
  const u = extractResponsesUsage(data);
  return { id: data.id || `chatcmpl_${Date.now()}`, object: "chat.completion", created: data.created_at || Math.floor(Date.now() / 1000), model: data.model || fallbackModel, choices: [{ index: 0, message: msg, finish_reason: toolCalls.length ? "tool_calls" : data.status === "incomplete" ? "length" : "stop" }], usage: { prompt_tokens: u.inputTokens, completion_tokens: u.outputTokens, total_tokens: u.inputTokens + u.outputTokens, prompt_tokens_details: { cached_tokens: u.cachedTokens } } };
}

function convertResponsesJsonToAnthropic(data, fallbackModel) {
  const content = []; let hasToolUse = false;
  if (Array.isArray(data.output)) {
    for (const item of data.output) {
      if (item.type === "reasoning" && Array.isArray(item.summary)) { const t = item.summary.map((s) => s.text || "").filter(Boolean).join("\n"); if (t) content.push({ type: "thinking", thinking: t }); }
      else if (item.type === "message" && Array.isArray(item.content)) { for (const c of item.content) if (c && (c.type === "output_text" || c.type === "text") && c.text) content.push({ type: "text", text: c.text }); }
      else if (item.type === "function_call") { hasToolUse = true; let inp = {}; try { inp = typeof item.arguments === "string" ? JSON.parse(item.arguments || "{}") : item.arguments || {}; } catch {} content.push({ type: "tool_use", id: item.call_id || item.id || `toolu_${Date.now()}`, name: item.name || "", input: inp }); }
    }
  }
  if (!content.length && typeof data.output_text === "string" && data.output_text) content.push({ type: "text", text: data.output_text });
  if (!content.length) content.push({ type: "text", text: "" });
  const u = extractResponsesUsage(data);
  return { id: data.id || `msg_${Date.now()}`, type: "message", role: "assistant", model: data.model || fallbackModel, content, stop_reason: hasToolUse ? "tool_use" : data.status === "incomplete" ? "max_tokens" : "end_turn", stop_sequence: null, usage: { input_tokens: u.inputTokens, output_tokens: u.outputTokens, cache_read_input_tokens: u.cachedTokens } };
}

function convertChatJsonToAnthropic(chat, fallbackModel) {
  const ch = chat.choices?.[0] || {}, msg = ch.message || {}, content = [];
  if (msg.reasoning_content) content.push({ type: "thinking", thinking: msg.reasoning_content });
  if (msg.content) content.push({ type: "text", text: msg.content });
  if (Array.isArray(msg.tool_calls)) for (const tc of msg.tool_calls) { let inp = {}; try { inp = JSON.parse(tc.function?.arguments || "{}"); } catch {} content.push({ type: "tool_use", id: tc.id || `toolu_${Date.now()}`, name: tc.function?.name || "", input: inp }); }
  if (!content.length) content.push({ type: "text", text: "" });
  const u = extractChatUsage(chat);
  return { id: chat.id || `msg_${Date.now()}`, type: "message", role: "assistant", model: chat.model || fallbackModel, content, stop_reason: (msg.tool_calls?.length || ch.finish_reason === "tool_calls") ? "tool_use" : ch.finish_reason === "length" ? "max_tokens" : "end_turn", stop_sequence: null, usage: { input_tokens: u.inputTokens, output_tokens: u.outputTokens, cache_read_input_tokens: u.cachedTokens } };
}

// ============================================================================
// MODELS ROUTE & AUTH
// ============================================================================
async function handleModelsRoute(request, env, ctx, url, upstreamConfig, modelAliases) {
  const bypass = url.searchParams.get("refresh") === "1";
  if (!bypass && modelsCache.payload && Date.now() < modelsCache.expiresAt) return jsonResponse(modelsCache.payload, 200, { "X-Cache": "HIT-ISOLATE" });
  if (!bypass && env.GATEWAY_KV) {
    try { const kv = await env.GATEWAY_KV.get("models_cache_v3", "json"); if (kv?.data) { modelsCache = { expiresAt: Date.now() + CONFIG.MODELS_CACHE_TTL_MS, payload: kv }; return jsonResponse(kv, 200, { "X-Cache": "HIT-KV" }); } } catch {}
  }
  const results = await Promise.allSettled(upstreamConfig.map(async (u) => {
    const t = resolveApiType(u);
    if (t === "gemini-web" || t === "claude-oauth") return fallbackStaticModels(u, upstreamConfig.length);
    const keys = Array.isArray(u.keys) ? u.keys.filter(Boolean) : [];
    if (!keys.length) return fallbackStaticModels(u, upstreamConfig.length);
    const chosen = selectOrderedKeys(u.name, keys, Math.floor(Math.random() * 1000))[0];
    try {
      const res = await fetchWithTimeout(`${String(u.baseUrl || "").replace(/\/+$/, "")}/models`, { method: "GET", headers: buildCleanHeaders(request.headers, chosen.apiKey, false, u) }, CONFIG.MODELS_TIMEOUT_MS);
      if (res.ok) {
        const d = await res.json();
        const list = Array.isArray(d) ? d : Array.isArray(d?.data) ? d.data : Array.isArray(d?.models) ? d.models : [];
        return list.filter((m) => m && (m.id || m.name)).map((m) => {
          const base = String(m.id || m.name).replace(/\s*\(.*?\)/g, "").trim();
          return { ...m, id: upstreamConfig.length > 1 ? `${base} (${u.name})` : base, owned_by: u.name };
        });
      }
    } catch {}
    return fallbackStaticModels(u, upstreamConfig.length);
  }));
  const all = Object.entries(modelAliases).map(([alias, target]) => ({ id: alias, object: "model", owned_by: `alias -> ${target}` }));
  for (const r of results) if (r.status === "fulfilled" && Array.isArray(r.value)) all.push(...r.value);
  const payload = { object: "list", data: Array.from(new Map(all.map((i) => [i.id, i])).values()) };
  if (payload.data.length) {
    modelsCache = { expiresAt: Date.now() + CONFIG.MODELS_CACHE_TTL_MS, payload };
    if (env.GATEWAY_KV) ctx.waitUntil(env.GATEWAY_KV.put("models_cache_v3", JSON.stringify(payload), { expirationTtl: 60 }).catch(() => {}));
  }
  return jsonResponse(payload, 200, { "X-Cache": "MISS" });
}

async function authenticateRequest(clientKey, env) {
  const masterKeys = env.WORKER_AUTH_KEY ? String(env.WORKER_AUTH_KEY).split(",").map((k) => k.trim()).filter(Boolean) : [];
  if (clientKey && masterKeys.includes(clientKey)) return { ok: true, keyLabel: "master" };
  if (clientKey && localState.virtualKeys?.[clientKey]) {
    const vk = localState.virtualKeys[clientKey];
    if (!vk.enabled) return { ok: false, status: 403, type: "authentication_error", message: "Virtual API Key đã bị khóa." };
    if (vk.rpm > 0 && !(await checkVirtualKeyRpm(env, clientKey, vk.rpm))) return { ok: false, status: 429, type: "rate_limit_error", message: `Vượt giới hạn ${vk.rpm} RPM cho '${vk.name}'.` };
    return { ok: true, keyLabel: `vk:${vk.name}` };
  }
  if (!env.WORKER_AUTH_KEY && Object.keys(localState.virtualKeys || {}).length === 0) return { ok: true, keyLabel: "open" };
  return { ok: false, status: 401, type: "authentication_error", message: "Unauthorized: Invalid API Key" };
}
function getAdminSecret(env) { return env.ADMIN_KEY ? String(env.ADMIN_KEY).trim() : (env.WORKER_AUTH_KEY ? String(env.WORKER_AUTH_KEY).split(",")[0].trim() : ""); }

// ============================================================================
// CLOUDFLARE AUTO-DEPLOY HELPER (SYNC SECRETS: UPSTREAM_CONFIG & MODEL_ALIASES)
// ============================================================================
async function syncSecretToCloudflare(env, secretName, secretValue) {
  if (!env.CF_API_TOKEN || !env.CF_ACCOUNT_ID || !env.CF_SCRIPT_NAME) {
    return { synced: false, skipped: true, reason: "Chưa cấu hình đủ CF_API_TOKEN, CF_ACCOUNT_ID, CF_SCRIPT_NAME" };
  }
  const url = `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(env.CF_ACCOUNT_ID)}/workers/scripts/${encodeURIComponent(env.CF_SCRIPT_NAME)}/secrets`;
  const textVal = typeof secretValue === "string" ? secretValue : JSON.stringify(secretValue);
  try {
    const res = await fetch(url, {
      method: "PUT",
      headers: {
        "Authorization": `Bearer ${env.CF_API_TOKEN}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        name: secretName,
        text: textVal,
        type: "secret_text"
      })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.success) {
      const errMsg = data?.errors?.[0]?.message || JSON.stringify(data?.errors || data).slice(0, 200);
      return { synced: false, skipped: false, error: `Cloudflare API HTTP ${res.status}: ${errMsg}` };
    }
    return { synced: true, skipped: false };
  } catch (err) {
    return { synced: false, skipped: false, error: err?.message || String(err) };
  }
}

function replaceKeyInUpstreamConfig(configArray, keyId, newKeyValue) {
  for (const u of configArray || []) {
    if (!Array.isArray(u.keys)) continue;
    for (let i = 0; i < u.keys.length; i++) {
      if (makeKeyId(u.name, u.keys[i]) === keyId) {
        u.keys[i] = newKeyValue;
        return { found: true, upstream: u, index: i, newKeyId: makeKeyId(u.name, newKeyValue) };
      }
    }
  }
  return { found: false };
}

function validateUpstreamList(list) {
  if (!Array.isArray(list) || list.length === 0) return "UPSTREAM_CONFIG phải là mảng JSON không rỗng!";
  const names = new Set();
  for (let i = 0; i < list.length; i++) {
    const u = list[i];
    if (!u || typeof u !== "object") return `Phần tử #${i + 1} không hợp lệ.`;
    const name = String(u.name || "").trim();
    if (!name) return `Upstream #${i + 1} thiếu trường 'name'.`;
    if (names.has(name.toLowerCase())) return `Trùng tên upstream '${name}'.`;
    names.add(name.toLowerCase());
    if (!String(u.baseUrl || "").trim() && resolveApiType(u) !== "claude-oauth") return `Upstream '${name}' thiếu trường 'baseUrl'.`;
  }
  return "";
}

// ============================================================================
// DURABLE OBJECT COMMUNICATION & STATE
// ============================================================================
function getDOStub(env) { return env.GATEWAY_STATE ? env.GATEWAY_STATE.get(env.GATEWAY_STATE.idFromName("global-gateway-v3")) : null; }

async function syncLocalStateFromDO(env, force = false) {
  const stub = getDOStub(env);
  if (!stub || (!force && Date.now() - localState.syncedAt < CONFIG.STATE_SYNC_TTL_MS)) return;
  try {
    const res = await stub.fetch("https://do.internal/snapshot");
    if (res.ok) {
      const s = await res.json();
      localState.keyHealth = s.keyHealth || {};
      localState.geminiDaily = s.geminiDaily || { date: getTodayVN(), counts: {} };
      localState.geminiCookies = s.geminiCookies || {};
      localState.claudeTokens = s.claudeTokens || {};
      localState.routing = normalizeRoutingConfig(s.routing);
      localState.stats = s.stats || localState.stats;
      localState.virtualKeys = s.virtualKeys || {};
      localState.logs = s.logs || [];
      localState.syncedAt = Date.now();
    }
  } catch {}
}

async function getNextRoundRobinIndex(env) {
  const stub = getDOStub(env);
  if (!stub) return { index: localRrCounter++, routing: localState.routing };
  try {
    const r = await stub.fetch("https://do.internal/next-rr", { method: "POST" });
    if (r.ok) {
      const d = await r.json();
      if (d.routing) localState.routing = normalizeRoutingConfig(d.routing);
      return { index: Number(d.index || 0), routing: localState.routing };
    }
  } catch {}
  return { index: localRrCounter++, routing: localState.routing };
}

async function checkVirtualKeyRpm(env, token, rpmLimit) {
  const stub = getDOStub(env);
  if (!stub) return true;
  try {
    const r = await stub.fetch("https://do.internal/check-rpm", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token, rpmLimit }) });
    if (r.ok) return Boolean((await r.json()).allowed);
  } catch {}
  return true;
}

function reportKeyOutcome(env, ctx, payload) {
  applyKeyOutcomeToState(localState, payload);
  const stub = getDOStub(env);
  if (stub && ctx) ctx.waitUntil(stub.fetch("https://do.internal/report-key", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) }).catch(() => {}));
}

function recordRequestLog(env, ctx, entry) {
  applyLogToState(localState, entry);
  const stub = getDOStub(env);
  if (stub && ctx) ctx.waitUntil(stub.fetch("https://do.internal/report-log", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(entry) }).catch(() => {}));
}

function applyKeyOutcomeToState(target, p) {
  if (!p?.keyId) return;
  const now = Date.now();
  const cur = target.keyHealth[p.keyId] || { keyId: p.keyId, upstream: p.upstream || "unknown", keyMask: p.keyMask || "***", okCount: 0, errCount: 0, consecutiveErrors: 0, ewmaTtfbMs: 0, cooldownUntil: 0, lastStatus: 0, lastError: "", updatedAt: now };
  cur.updatedAt = now;
  if (p.upstream) cur.upstream = p.upstream;
  if (p.keyMask) cur.keyMask = p.keyMask;
  if (p.ok) {
    cur.okCount++; cur.consecutiveErrors = 0; cur.cooldownUntil = 0; cur.lastStatus = 200; cur.lastError = "";
    if (typeof p.ttfbMs === "number" && p.ttfbMs > 0) cur.ewmaTtfbMs = cur.ewmaTtfbMs ? Math.round(CONFIG.EWMA_ALPHA * p.ttfbMs + (1 - CONFIG.EWMA_ALPHA) * cur.ewmaTtfbMs) : Math.round(p.ttfbMs);
  } else {
    cur.errCount++; cur.consecutiveErrors++; cur.lastStatus = p.status || 500; cur.lastError = String(p.error || "Error").slice(0, 140);
    const baseCd = p.cooldownMs || CONFIG.COOLDOWN_TRANSIENT_BASE_MS;
    const finalCd = (p.status === 401 || p.status === 403) ? baseCd : Math.min(baseCd * Math.min(Math.pow(2, Math.max(0, cur.consecutiveErrors - 1)), 8), 60 * 60 * 1000);
    cur.cooldownUntil = Math.max(cur.cooldownUntil, now + finalCd);
  }
  target.keyHealth[p.keyId] = cur;
}

function applyLogToState(target, entry) {
  target.stats.requests++;
  if (entry.status >= 200 && entry.status < 300 && !entry.error) target.stats.success++; else target.stats.errors++;
  target.stats.failovers += entry.failovers || 0;
  target.stats.inputTokens += entry.inputTokens || 0;
  target.stats.outputTokens += entry.outputTokens || 0;
  target.stats.cachedTokens += entry.cachedTokens || 0;
  target.logs.unshift(entry);
  if (target.logs.length > CONFIG.MAX_RECENT_LOGS) target.logs.length = CONFIG.MAX_RECENT_LOGS;
}

// ============================================================================
// DURABLE OBJECT: GatewayState
// ============================================================================
export class GatewayState {
  constructor(state, env) {
    this.state = state; this.env = env; this.loaded = false; this.dirty = false; this.lastFlushAt = 0;
    this.data = {
      keyHealth: {},
      geminiDaily: { date: getTodayVN(), counts: {} },
      geminiCookies: {},
      geminiSessions: {},
      claudeTokens: {},
      routing: { ...DEFAULT_ROUTING_CONFIG, modelOverrides: {} },
      stats: { requests: 0, success: 0, errors: 0, failovers: 0, inputTokens: 0, outputTokens: 0, cachedTokens: 0 },
      virtualKeys: {},
      logs: []
    };
    this.rrCounter = 0;
    this.rpmBuckets = new Map();
    this.geminiBusy = new Map();
    this.geminiThreads = new Map();
    this.geminiFaqCache = new Map();
  }

  async ensureLoaded() {
    if (this.loaded) return;
    const [s, savedRouting] = await Promise.all([
      this.state.storage.get("gateway_state_v3").catch(() => null),
      this.state.storage.get("gateway_routing_v3").catch(() => null)
    ]);
    if (s && typeof s === "object") {
      this.data = {
        keyHealth: s.keyHealth || {},
        geminiDaily: s.geminiDaily || { date: getTodayVN(), counts: {} },
        geminiCookies: s.geminiCookies || {},
        geminiSessions: s.geminiSessions || {},
        claudeTokens: s.claudeTokens || {},
        routing: normalizeRoutingConfig(savedRouting || s.routing),
        stats: s.stats || this.data.stats,
        virtualKeys: s.virtualKeys || {},
        logs: Array.isArray(s.logs) ? s.logs : []
      };
    } else if (savedRouting) {
      this.data.routing = normalizeRoutingConfig(savedRouting);
    }
    this.ensureDailyBucket();
    this.loaded = true;
  }

  ensureDailyBucket() {
    const today = getTodayVN();
    if (!this.data.geminiDaily || this.data.geminiDaily.date !== today) {
      this.data.geminiDaily = { date: today, counts: {} };
      this.dirty = true;
    }
  }

  async flushIfNeeded(force = false) {
    if (!this.dirty && !force) return;
    const now = Date.now();
    if (force || now - this.lastFlushAt > 4000) {
      this.dirty = false; this.lastFlushAt = now;
      await this.state.storage.put("gateway_state_v3", this.data);
    }
  }

  async fetch(request) {
    await this.ensureLoaded();
    const path = new URL(request.url).pathname;

    if (path === "/snapshot" && request.method === "GET") {
      this.ensureDailyBucket();
      const safeCookies = {};
      for (const [k, v] of Object.entries(this.data.geminiCookies || {})) {
        safeCookies[k] = { updatedAt: v.updatedAt || 0, source: v.source || "rotated", mask: maskApiKey(v.cookie || "") };
      }
      const safeClaude = {};
      for (const [k, v] of Object.entries(this.data.claudeTokens || {})) {
        safeClaude[k] = { expiresAt: v.expiresAt || 0, updatedAt: v.updatedAt || 0, hasRotatedRefresh: Boolean(v.currentRefreshToken) };
      }
      return Response.json({ keyHealth: this.data.keyHealth, geminiDaily: this.data.geminiDaily, geminiCookies: safeCookies, claudeTokens: safeClaude, routing: this.data.routing, stats: this.data.stats, virtualKeys: this.data.virtualKeys, logs: this.data.logs });
    }

    if (path === "/claude-oauth/get-token" && request.method === "POST") {
      const { keyId, refreshToken, forceRefresh } = await request.json();
      const existing = this.data.claudeTokens[keyId];
      if (!forceRefresh && existing?.accessToken && existing.expiresAt && Date.now() < existing.expiresAt - 120000) {
        return Response.json({ ok: true, accessToken: existing.accessToken, expiresAt: existing.expiresAt });
      }
      const rtToUse = existing?.currentRefreshToken || refreshToken;
      let exchanged = await exchangeClaudeRefreshToken(rtToUse);
      if (!exchanged.ok && rtToUse !== refreshToken) {
        exchanged = await exchangeClaudeRefreshToken(refreshToken);
      }
      if (!exchanged.ok) return Response.json({ ok: false, error: exchanged.error }, { status: 401 });
      this.data.claudeTokens[keyId] = {
        accessToken: exchanged.accessToken,
        currentRefreshToken: exchanged.newRefreshToken || rtToUse,
        expiresAt: exchanged.expiresAt,
        updatedAt: Date.now()
      };
      await this.flushIfNeeded(true);
      return Response.json({ ok: true, accessToken: exchanged.accessToken, expiresAt: exchanged.expiresAt });
    }

    if (path === "/set-routing" && request.method === "POST") {
      try {
        const next = normalizeRoutingConfig(await request.json());
        this.data.routing = next;
        this.rrCounter = 0;
        await this.state.storage.put("gateway_routing_v3", this.data.routing);
        return Response.json({ ok: true, routing: this.data.routing });
      } catch (err) {
        return Response.json({ ok: false, error: `DO set-routing error: ${err?.message || err}` }, { status: 500 });
      }
    }

    if (path === "/next-rr" && request.method === "POST") {
      const idx = this.rrCounter++;
      return Response.json({ index: idx, routing: this.data.routing });
    }

    if (path === "/report-key" && request.method === "POST") { applyKeyOutcomeToState(this.data, await request.json()); this.dirty = true; await this.flushIfNeeded(false); return Response.json({ ok: true }); }
    if (path === "/report-log" && request.method === "POST") { applyLogToState(this.data, await request.json()); this.dirty = true; await this.flushIfNeeded(false); return Response.json({ ok: true }); }

    if (path === "/check-rpm" && request.method === "POST") {
      const { token, rpmLimit } = await request.json();
      const now = Date.now(), arr = (this.rpmBuckets.get(token) || []).filter((t) => t > now - 60000);
      if (arr.length >= rpmLimit) { this.rpmBuckets.set(token, arr); return Response.json({ allowed: false }); }
      arr.push(now); this.rpmBuckets.set(token, arr); return Response.json({ allowed: true });
    }

    if (path === "/reset-key" && request.method === "POST") {
      const { keyId } = await request.json();
      if (keyId === "ALL") {
        for (const k of Object.values(this.data.keyHealth)) { k.cooldownUntil = 0; k.consecutiveErrors = 0; k.lastError = ""; }
        this.data.geminiSessions = {}; this.geminiBusy.clear(); this.geminiThreads.clear(); this.geminiFaqCache.clear();
      } else if (this.data.keyHealth[keyId]) {
        this.data.keyHealth[keyId].cooldownUntil = 0; this.data.keyHealth[keyId].consecutiveErrors = 0; this.data.keyHealth[keyId].lastError = "";
        delete this.data.geminiSessions[keyId]; this.geminiBusy.delete(keyId);
      }
      await this.flushIfNeeded(true);
      return Response.json({ ok: true });
    }

    if (path === "/update-cookie" && request.method === "POST") {
      const { keyId, cookie } = await request.json();
      if (!keyId || !cookie || !String(cookie).includes("__Secure-1PSID")) return Response.json({ ok: false, error: "Cookie phải chứa __Secure-1PSID" }, { status: 400 });
      this.data.geminiCookies[keyId] = { cookie: String(cookie).trim(), updatedAt: Date.now(), source: "admin-hotswap" };
      delete this.data.geminiSessions[keyId];
      this.geminiBusy.delete(keyId);
      if (this.data.keyHealth[keyId]) { this.data.keyHealth[keyId].cooldownUntil = 0; this.data.keyHealth[keyId].consecutiveErrors = 0; this.data.keyHealth[keyId].lastError = ""; }
      await this.flushIfNeeded(true);
      return Response.json({ ok: true });
    }

    if (path === "/virtual-keys" && request.method === "POST") {
      const b = await request.json();
      if (b.action === "create") {
        const token = `sk-gw-${crypto.randomUUID().replace(/-/g, "").slice(0, 24)}`;
        this.data.virtualKeys[token] = { name: String(b.name || "client").slice(0, 40), rpm: Math.max(0, Number(b.rpm || 0)), enabled: true, createdAt: Date.now() };
        await this.flushIfNeeded(true); return Response.json({ ok: true, token });
      }
      if (b.action === "toggle" && this.data.virtualKeys[b.token]) { this.data.virtualKeys[b.token].enabled = !this.data.virtualKeys[b.token].enabled; await this.flushIfNeeded(true); return Response.json({ ok: true }); }
      if (b.action === "delete" && this.data.virtualKeys[b.token]) { delete this.data.virtualKeys[b.token]; await this.flushIfNeeded(true); return Response.json({ ok: true }); }
      return Response.json({ ok: false }, { status: 400 });
    }

    if (path === "/clear-stats" && request.method === "POST") {
      this.data.stats = { requests: 0, success: 0, errors: 0, failovers: 0, inputTokens: 0, outputTokens: 0, cachedTokens: 0 };
      this.data.logs = []; await this.flushIfNeeded(true); return Response.json({ ok: true });
    }

    if (path === "/gemini-web/acquire" && request.method === "POST") return this.handleGeminiAcquire(await request.json());
    if (path === "/gemini-web/release" && request.method === "POST") return this.handleGeminiRelease(await request.json());

    return new Response("Not Found", { status: 404 });
  }

  async handleGeminiAcquire({ keyId, fallbackCookie, model, sessionKey, prepared, antiBan }) {
    const ab = { ...GEMINI_DEFAULT_ANTIBAN, ...(antiBan || {}) };
    const now = Date.now();
    let faqCacheKey = "";
    if (ab.cacheFaqTtlMs > 0 && prepared?.isSingleTurnPureChat) {
      faqCacheKey = `${model}|${fnv1aHash(prepared.fullPrompt).toString(16)}`;
      const hit = this.geminiFaqCache.get(faqCacheKey);
      if (hit && now < hit.expiresAt) return Response.json({ cached: hit });
    }
    this.ensureDailyBucket();
    const dailyUsed = this.data.geminiDaily.counts[keyId] || 0;
    if (ab.maxRpdPerCookie > 0 && dailyUsed >= ab.maxRpdPerCookie) {
      return Response.json({ cap: "rpd", message: `Chạm trần ${ab.maxRpdPerCookie} lượt/ngày` }, { status: 429, headers: { "X-Gemini-Soft-Cap": "rpd" } });
    }
    let busy = this.geminiBusy.get(keyId);
    if (!busy) { busy = { inFlight: false, lockedAt: 0, queueLen: 0, lastEndAt: 0, rpmTimestamps: [] }; this.geminiBusy.set(keyId, busy); }
    if (busy.inFlight && Date.now() - busy.lockedAt > 95000) busy.inFlight = false;
    busy.rpmTimestamps = busy.rpmTimestamps.filter((t) => t > now - 60000);
    if (ab.maxRpmPerCookie > 0 && busy.rpmTimestamps.length >= ab.maxRpmPerCookie) {
      return Response.json({ cap: "rpm", message: `Chạm trần ${ab.maxRpmPerCookie} RPM` }, { status: 429, headers: { "X-Gemini-Soft-Cap": "rpm" } });
    }
    if (busy.inFlight) {
      if (ab.failFastOnBusy || busy.queueLen >= (ab.maxConcurrentQueue || 2)) return Response.json({ busy: true }, { status: 503, headers: { "X-Gemini-Busy": "1" } });
      busy.queueLen++;
      const dl = Date.now() + 20000;
      while (busy.inFlight && Date.now() < dl) await sleep(250);
      busy.queueLen = Math.max(0, busy.queueLen - 1);
      if (busy.inFlight) return Response.json({ busy: true }, { status: 503, headers: { "X-Gemini-Busy": "1" } });
    }
    busy.inFlight = true; busy.lockedAt = Date.now();
    if (busy.lastEndAt > 0 && ab.minIntervalMs > 0) {
      const waitMs = busy.lastEndAt + ab.minIntervalMs + (ab.jitterMs > 0 ? Math.floor(Math.random() * ab.jitterMs) : 0) - Date.now();
      if (waitMs > 0) {
        if (ab.failFastOnBusy && waitMs > 2500) { busy.inFlight = false; return Response.json({ busy: true }, { status: 503, headers: { "X-Gemini-Busy": "1" } }); }
        await sleep(waitMs);
      }
    }
    busy.rpmTimestamps.push(Date.now());
    this.data.geminiDaily.counts[keyId] = dailyUsed + 1;
    this.dirty = true;
    let convMeta = ["", "", ""], outgoingPrompt = prepared.fullPrompt;
    const threadKey = (ab.reuseConversation && sessionKey) ? `${keyId}:${model}:${sessionKey}` : "";
    if (threadKey) {
      const prev = this.geminiThreads.get(threadKey);
      if (prev && Date.now() < prev.expiresAt && prepared.msgCount > prev.msgCount && prev.cid) {
        convMeta = [prev.cid, prev.rid || "", prev.rcid || ""];
        outgoingPrompt = (prev.sysHash === prepared.sysHash || !prepared.sysJoined) ? prepared.latestUserPrompt : `[Updated Context]\n${prepared.sysJoined}\n\n[User]\n${prepared.latestUserPrompt}`;
      }
    }
    const activeCookie = this.data.geminiCookies[keyId]?.cookie || fallbackCookie;
    const savedSess = this.data.geminiSessions[keyId] || null;
    const validSess = (savedSess && savedSess.snlm0e && Date.now() < savedSess.expiresAt) ? savedSess : null;
    const reqId = (savedSess?.reqId || Math.floor(100000 + Math.random() * 800000)) + 100000;
    if (savedSess) savedSess.reqId = reqId;
    await this.flushIfNeeded(false);
    return Response.json({ ok: true, cookie: activeCookie, session: validSess, reqId, convMeta, outgoingPrompt, threadKey, faqCacheKey });
  }

  async handleGeminiRelease({ keyId, cookie, session, clearSession, threadKey, meta, sysHash, msgCount, threadTtlMs, faqCacheKey, faqText, faqReasoning, cacheFaqTtlMs }) {
    const busy = this.geminiBusy.get(keyId);
    if (busy) { busy.inFlight = false; busy.lastEndAt = Date.now(); }
    if (cookie) {
      const prev = this.data.geminiCookies[keyId];
      if (!prev || prev.cookie !== cookie) { this.data.geminiCookies[keyId] = { cookie, updatedAt: Date.now(), source: prev?.source === "admin-hotswap" ? "admin-hotswap" : "rotated" }; this.dirty = true; }
    }
    if (clearSession) { delete this.data.geminiSessions[keyId]; this.dirty = true; }
    else if (session?.snlm0e) { this.data.geminiSessions[keyId] = session; this.dirty = true; }
    if (threadKey && meta?.cid) {
      this.geminiThreads.set(threadKey, { cid: meta.cid, rid: meta.rid || "", rcid: meta.rcid || "", sysHash, msgCount: msgCount + 1, expiresAt: Date.now() + (threadTtlMs || GEMINI_DEFAULT_ANTIBAN.threadTtlMs) });
      if (this.geminiThreads.size > 300) { const first = this.geminiThreads.keys().next().value; if (first) this.geminiThreads.delete(first); }
    }
    if (faqCacheKey && faqText && cacheFaqTtlMs > 0) {
      this.geminiFaqCache.set(faqCacheKey, { text: faqText, reasoning: faqReasoning || "", expiresAt: Date.now() + cacheFaqTtlMs });
      if (this.geminiFaqCache.size > 150) { const first = this.geminiFaqCache.keys().next().value; if (first) this.geminiFaqCache.delete(first); }
    }
    await this.flushIfNeeded(false);
    return Response.json({ ok: true });
  }
}

// ============================================================================
// ADMIN ROUTES & DASHBOARD (/admin)
// ============================================================================
async function handleAdminRoute(request, env, url, rawPath) {
  if (rawPath === "/admin" && request.method === "GET") return new Response(renderAdminHTML(), { status: 200, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
  const adminSecret = getAdminSecret(env);
  const provided = extractClientApiKey(request) || url.searchParams.get("key") || "";
  if (adminSecret && provided !== adminSecret) return jsonResponse({ error: "Unauthorized Admin Key" }, 401);
  const stub = getDOStub(env);

  if (rawPath === "/admin/api/state" && request.method === "GET") {
    await syncLocalStateFromDO(env, true);
    const parsedCfg = parseUpstreamConfig(env.UPSTREAM_CONFIG);
    const todayCounts = localState.geminiDaily?.counts || {};
    const upstreams = (parsedCfg.data || []).map((u) => {
      const apiT = resolveApiType(u), isGWeb = apiT === "gemini-web", ab = isGWeb ? resolveGeminiAntiBan(u) : null;
      return {
        name: u.name, apiType: apiT, priority: u.priority ?? 100,
        models: Array.isArray(u.models) ? u.models : [],
        keysCount: Array.isArray(u.keys) ? u.keys.length : 0, fallbacks: u.fallbackUpstreams || [],
        keys: (Array.isArray(u.keys) ? u.keys.filter(Boolean) : []).map((k) => {
          const keyId = makeKeyId(u.name, k), h = localState.keyHealth[keyId] || {}, cm = localState.geminiCookies?.[keyId];
          const isRefreshToken = apiT === "claude-oauth" && String(k).startsWith("sk-ant-ort01-");
          return {
            keyId, upstream: u.name, apiType: apiT,
            keyMask: cm?.mask || maskApiKey(k),
            cookieSource: isRefreshToken ? "auto-refresh" : (cm?.source || ""),
            dailyUsed: isGWeb ? (todayCounts[keyId] || 0) : 0,
            dailyLimit: isGWeb ? ab.maxRpdPerCookie : 0,
            okCount: h.okCount || 0, errCount: h.errCount || 0, ewmaTtfbMs: h.ewmaTtfbMs || 0,
            cooldownUntil: h.cooldownUntil || 0, lastStatus: h.lastStatus || 0, lastError: h.lastError || ""
          };
        })
      };
    });
    return jsonResponse({
      version: CONFIG.VERSION,
      now: Date.now(),
      storageMode: stub ? "Durable Object (Global)" : "Local",
      kvEnabled: Boolean(env.GATEWAY_KV),
      cfAutoDeploy: Boolean(env.CF_API_TOKEN && env.CF_ACCOUNT_ID && env.CF_SCRIPT_NAME),
      aliases: parseModelAliases(env.MODEL_ALIASES),
      routing: localState.routing,
      upstreams,
      stats: localState.stats,
      virtualKeys: localState.virtualKeys,
      logs: localState.logs
    });
  }

  if (rawPath === "/admin/api/config" && request.method === "GET") {
    const parsedCfg = parseUpstreamConfig(env.UPSTREAM_CONFIG);
    const aliases = parseModelAliases(env.MODEL_ALIASES);
    return jsonResponse({
      ok: true,
      cfAutoDeploy: Boolean(env.CF_API_TOKEN && env.CF_ACCOUNT_ID && env.CF_SCRIPT_NAME),
      upstreams: parsedCfg.data || [],
      aliases
    });
  }

  if (rawPath === "/admin/api/config/upstreams" && request.method === "POST") {
    try {
      const body = await request.json();
      const upstreams = body?.upstreams;
      const errMsg = validateUpstreamList(upstreams);
      if (errMsg) return jsonResponse({ ok: false, error: errMsg }, 400);

      const cfSync = await syncSecretToCloudflare(env, "UPSTREAM_CONFIG", upstreams);
      if (!cfSync.synced) {
        return jsonResponse({ ok: false, error: cfSync.error || cfSync.reason || "Không thể deploy UPSTREAM_CONFIG lên Cloudflare" }, 500);
      }

      modelsCache = { expiresAt: 0, payload: null };
      if (env.GATEWAY_KV) await env.GATEWAY_KV.delete("models_cache_v3").catch(() => {});
      if (stub) {
        await stub.fetch("https://do.internal/reset-key", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ keyId: "ALL" })
        }).catch(() => {});
      }
      return jsonResponse({ ok: true, syncedToCloudflare: true, count: upstreams.length });
    } catch (err) {
      return jsonResponse({ ok: false, error: err?.message || String(err) }, 500);
    }
  }

  if (rawPath === "/admin/api/config/aliases" && request.method === "POST") {
    try {
      const body = await request.json();
      const aliases = body?.aliases;
      if (!aliases || typeof aliases !== "object" || Array.isArray(aliases)) {
        return jsonResponse({ ok: false, error: "MODEL_ALIASES phải là JSON object" }, 400);
      }
      const clean = {};
      for (const [k, v] of Object.entries(aliases)) {
        const ak = String(k || "").trim(), av = String(v || "").trim();
        if (ak && av) clean[ak] = av;
      }

      const cfSync = await syncSecretToCloudflare(env, "MODEL_ALIASES", clean);
      if (!cfSync.synced) {
        return jsonResponse({ ok: false, error: cfSync.error || cfSync.reason || "Không thể deploy MODEL_ALIASES lên Cloudflare" }, 500);
      }

      modelsCache = { expiresAt: 0, payload: null };
      if (env.GATEWAY_KV) await env.GATEWAY_KV.delete("models_cache_v3").catch(() => {});
      return jsonResponse({ ok: true, syncedToCloudflare: true, count: Object.keys(clean).length });
    } catch (err) {
      return jsonResponse({ ok: false, error: err?.message || String(err) }, 500);
    }
  }

  if (rawPath === "/admin/api/routing" && request.method === "POST") {
    try {
      const body = await request.json();
      const next = normalizeRoutingConfig(body);
      if (stub) {
        const r = await stub.fetch("https://do.internal/set-routing", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(next)
        });
        const rawText = await r.text();
        let data = null;
        try { data = JSON.parse(rawText); } catch {}
        if (!r.ok || !data) return jsonResponse({ ok: false, error: data?.error || `DO /set-routing trả HTTP ${r.status}` }, 500);
        localState.routing = normalizeRoutingConfig(data.routing || next);
        await syncLocalStateFromDO(env, true);
        return jsonResponse(data, 200);
      }
      localState.routing = next;
      return jsonResponse({ ok: true, routing: localState.routing });
    } catch (err) {
      return jsonResponse({ ok: false, error: `Worker /admin/api/routing error: ${err?.message || err}` }, 500);
    }
  }

  if (rawPath === "/admin/api/models" && request.method === "GET") {
    const r = await fetchAdminModelsDetail(request, env, url.searchParams.get("refresh") === "1");
    return jsonResponse(r, r.error ? 500 : 200);
  }
  if (rawPath === "/admin/api/reset-key" && request.method === "POST") {
    const body = await request.json();
    if (stub) await stub.fetch("https://do.internal/reset-key", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    await syncLocalStateFromDO(env, true);
    return jsonResponse({ ok: true });
  }

  if (rawPath === "/admin/api/update-cookie" && request.method === "POST") {
    const body = await request.json();
    const keyId = String(body.keyId || "").trim();
    const cookie = sanitizeCookieString(body.cookie || "");
    if (!keyId || !cookie || !cookie.includes("__Secure-1PSID")) return jsonResponse({ ok: false, error: "Cookie phải chứa __Secure-1PSID" }, 400);

    if (stub) {
      const r = await stub.fetch("https://do.internal/update-cookie", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ keyId, cookie }) });
      if (!r.ok) return jsonResponse(await r.json(), r.status);
    }

    let cfSync = { synced: false, skipped: true, reason: "" };
    const cfg = parseUpstreamConfig(env.UPSTREAM_CONFIG);
    if (!cfg.error && cfg.data) {
      const replaced = replaceKeyInUpstreamConfig(cfg.data, keyId, cookie);
      if (replaced.found) {
        cfSync = await syncSecretToCloudflare(env, "UPSTREAM_CONFIG", cfg.data);
        if (stub && replaced.newKeyId && replaced.newKeyId !== keyId) {
          await stub.fetch("https://do.internal/update-cookie", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ keyId: replaced.newKeyId, cookie }) }).catch(() => {});
        }
      }
    }
    await syncLocalStateFromDO(env, true);
    return jsonResponse({ ok: true, syncedToCloudflare: Boolean(cfSync.synced), cfNote: cfSync.error || cfSync.reason || "" });
  }

  if (rawPath === "/admin/api/edit-key" && request.method === "POST") {
    const body = await request.json();
    const keyId = String(body.keyId || "").trim();
    const newKey = String(body.newKey || "").trim();
    if (!keyId || !newKey) return jsonResponse({ ok: false, error: "Thiếu keyId hoặc giá trị key mới" }, 400);

    const cfg = parseUpstreamConfig(env.UPSTREAM_CONFIG);
    if (cfg.error) return jsonResponse({ ok: false, error: cfg.error }, 500);

    const replaced = replaceKeyInUpstreamConfig(cfg.data, keyId, newKey);
    if (!replaced.found) return jsonResponse({ ok: false, error: "Không tìm thấy key tương ứng trong UPSTREAM_CONFIG" }, 404);

    if (resolveApiType(replaced.upstream) === "gemini-web") {
      if (!newKey.includes("__Secure-1PSID")) return jsonResponse({ ok: false, error: "Cookie Gemini phải chứa __Secure-1PSID" }, 400);
      if (stub) await stub.fetch("https://do.internal/update-cookie", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ keyId, cookie: sanitizeCookieString(newKey) }) }).catch(() => {});
    }

    const cfSync = await syncSecretToCloudflare(env, "UPSTREAM_CONFIG", cfg.data);
    if (!cfSync.synced) return jsonResponse({ ok: false, error: cfSync.error || cfSync.reason || "Không thể đồng bộ lên Cloudflare" }, 500);

    if (stub) await stub.fetch("https://do.internal/reset-key", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ keyId }) }).catch(() => {});
    await syncLocalStateFromDO(env, true);
    return jsonResponse({ ok: true, syncedToCloudflare: true });
  }

  if (rawPath === "/admin/api/virtual-keys" && request.method === "POST") {
    if (!stub) return jsonResponse({ ok: false, error: "Cần Durable Object GATEWAY_STATE" }, 400);
    const r = await stub.fetch("https://do.internal/virtual-keys", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(await request.json()) });
    const data = await r.json(); await syncLocalStateFromDO(env, true); return jsonResponse(data, r.status);
  }
  if (rawPath === "/admin/api/clear-stats" && request.method === "POST") {
    if (stub) await stub.fetch("https://do.internal/clear-stats", { method: "POST" });
    await syncLocalStateFromDO(env, true);
    return jsonResponse({ ok: true });
  }
  return jsonResponse({ error: "Not Found" }, 404);
}

async function fetchAdminModelsDetail(request, env, forceRefresh = false) {
  const cfg = parseUpstreamConfig(env.UPSTREAM_CONFIG);
  if (cfg.error) return { error: cfg.error, upstreams: [], models: [] };
  const upstreamConfig = cfg.data, modelAliases = parseModelAliases(env.MODEL_ALIASES), total = upstreamConfig.length;
  const perUpstream = await Promise.all(upstreamConfig.map(async (u) => {
    const start = Date.now(), keys = Array.isArray(u.keys) ? u.keys.filter(Boolean) : [], apiT = resolveApiType(u), base = String(u.baseUrl || (apiT === "claude-oauth" ? "https://api.anthropic.com/v1" : "")).replace(/\/+$/, "");
    const makeStatic = () => fallbackStaticModels(u, total).map((m) => ({ rawId: String(m.id).replace(/\s*\(.*?\)/g, "").trim(), displayId: m.id, upstream: u.name, ownedBy: u.name, source: "static" }));
    if (apiT === "gemini-web" || apiT === "claude-oauth" || !keys.length) {
      const list = makeStatic();
      return { name: u.name, baseUrl: base || "https://gemini.google.com", apiType: apiT, status: list.length ? "live" : "error", httpStatus: 200, latencyMs: 0, count: list.length, error: list.length ? "" : "Thiếu models/keys", models: list };
    }
    let lastHttp = 0, lastErr = "";
    for (const k of selectOrderedKeys(u.name, keys, Math.floor(Math.random() * 1000)).slice(0, 3)) {
      try {
        const res = await fetchWithTimeout(`${base}/models`, { method: "GET", headers: buildCleanHeaders(request.headers, k.apiKey, false, u) }, CONFIG.MODELS_TIMEOUT_MS);
        lastHttp = res.status;
        if (res.ok) {
          const d = await res.json();
          const raw = Array.isArray(d) ? d : Array.isArray(d?.data) ? d.data : Array.isArray(d?.models) ? d.models : [];
          const models = raw.filter((m) => m && (m.id || m.name)).map((m) => { const rId = String(m.id || m.name).replace(/\s*\(.*?\)/g, "").trim(); return { rawId: rId, displayId: total > 1 ? `${rId} (${u.name})` : rId, upstream: u.name, ownedBy: m.owned_by || u.name, source: "live" }; }).sort((a, b) => a.rawId.localeCompare(b.rawId));
          return { name: u.name, baseUrl: base, apiType: apiT, status: "live", httpStatus: res.status, latencyMs: Date.now() - start, count: models.length, error: "", models };
        }
        lastErr = `HTTP ${res.status}`;
      } catch (e) { lastErr = e?.message || "Timeout"; }
    }
    const list = makeStatic();
    return { name: u.name, baseUrl: base, apiType: apiT, status: list.length ? "fallback" : "error", httpStatus: lastHttp, latencyMs: Date.now() - start, count: list.length, error: lastErr, models: list };
  }));
  const all = Object.entries(modelAliases).map(([a, t]) => ({ rawId: a, displayId: a, upstream: "alias", ownedBy: `alias -> ${t}`, source: "alias" }));
  for (const u of perUpstream) all.push(...u.models);
  if (forceRefresh && all.length) {
    const payload = { object: "list", data: Array.from(new Map(all.map((m) => [m.displayId, { id: m.displayId, object: "model", owned_by: m.ownedBy }])).values()) };
    modelsCache = { expiresAt: Date.now() + CONFIG.MODELS_CACHE_TTL_MS, payload };
    if (env.GATEWAY_KV) await env.GATEWAY_KV.put("models_cache_v3", JSON.stringify(payload), { expirationTtl: 60 }).catch(() => {});
  }
  return { fetchedAt: Date.now(), totalModels: all.length, upstreams: perUpstream.map(({ models, ...meta }) => meta), models: all };
}

function renderAdminHTML() {
  return `<!DOCTYPE html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AI Gateway v3.7.0</title><style>
:root{--bg:#0b0f17;--card:#121826;--border:#1f2937;--text:#e5e7eb;--muted:#9ca3af;--accent:#3b82f6;--red:#ef4444}*{box-sizing:border-box}body{margin:0;font-family:system-ui,sans-serif;background:var(--bg);color:var(--text);font-size:14px}header{display:flex;justify-content:space-between;align-items:center;padding:14px 24px;background:var(--card);border-bottom:1px solid var(--border);flex-wrap:wrap;gap:12px}h1{margin:0;font-size:18px;display:flex;align-items:center;gap:8px}.badge{font-size:11px;padding:3px 8px;border-radius:999px;font-weight:600;background:#1e293b;color:#93c5fd}.badge.ok{background:#064e3b;color:#6ee7b7}.badge.warn{background:#78350f;color:#fcd34d}.badge.err{background:#7f1d1d;color:#fca5a5}main{max-width:1360px;margin:0 auto;padding:20px;display:grid;gap:16px}.tabs{display:flex;gap:8px;border-bottom:1px solid var(--border);padding-bottom:10px;flex-wrap:wrap}.tab-btn{background:transparent;border:1px solid transparent;color:var(--muted);padding:8px 16px;border-radius:8px;cursor:pointer;font-weight:600}.tab-btn.active{background:#1e293b;border-color:#334155;color:#fff}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px}.up-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px;margin-bottom:14px}.card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:16px}.up-card{background:#0f172a;border:1px solid var(--border);border-radius:8px;padding:12px}.stat-label{color:var(--muted);font-size:12px;margin-bottom:6px}.stat-val{font-size:24px;font-weight:700}.stat-sub{color:var(--muted);font-size:12px;margin-top:4px}.head{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;flex-wrap:wrap;gap:10px}.head h2{margin:0;font-size:15px}button{background:#1f2937;color:var(--text);border:1px solid #374151;padding:6px 12px;border-radius:6px;cursor:pointer;font-size:12px;font-weight:600}button:hover{background:#374151}button.primary{background:var(--accent);border-color:var(--accent);color:#fff}button.danger{background:#7f1d1d;border-color:#991b1b;color:#fecaca}input,select,textarea{background:#0f172a;color:var(--text);border:1px solid #334155;padding:7px 10px;border-radius:6px;font-size:13px;font-family:inherit}textarea{width:100%;resize:vertical;font-family:ui-monospace,monospace;font-size:12px}table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border)}th{color:var(--muted);font-size:12px;text-transform:uppercase}.mono{font-family:ui-monospace,monospace;font-size:12px}.wrap{overflow-x:auto}#loginBox{max-width:380px;margin:100px auto;text-align:center}.acts{display:flex;gap:6px;flex-wrap:wrap;align-items:center}.stack{display:grid;gap:16px}.hidden{display:none!important}#toast{position:fixed;bottom:20px;right:20px;background:#065f46;color:#ecfdf5;padding:9px 14px;border-radius:8px;font-size:13px;font-weight:600;opacity:0;transition:opacity .2s;pointer-events:none;z-index:999}#toast.show{opacity:1}.modal-bg{position:fixed;inset:0;background:rgba(0,0,0,.72);display:flex;align-items:center;justify-content:center;padding:16px;z-index:500}.modal{background:var(--card);border:1px solid #334155;border-radius:12px;width:100%;max-width:820px;max-height:92vh;overflow-y:auto;padding:20px}.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-bottom:12px}.field label{display:block;font-size:12px;color:var(--muted);margin-bottom:4px}.field input,.field select{width:100%}.chk{display:flex;align-items:center;gap:6px;font-size:13px;cursor:pointer}
</style></head><body>
<div id="loginBox" class="card"><h2 style="margin-top:0">AI Gateway v3.7.0 Admin</h2><input id="adminKeyInput" type="password" placeholder="ADMIN_KEY / WORKER_AUTH_KEY..." style="width:100%;margin-bottom:12px" onkeydown="if(event.key==='Enter')doLogin()"><button class="primary" style="width:100%;padding:9px" onclick="doLogin()">Đăng nhập</button><p id="loginErr" style="color:var(--red);font-size:12px"></p></div>
<div id="app" class="hidden"><header><h1>⚡ AI Gateway <span id="verBadge" class="badge">v3.7.0</span> <span id="storageBadge" class="badge">...</span> <span id="cfDeployBadge" class="badge">CF Sync: ...</span></h1><div class="acts"><button onclick="loadState()">↻ Làm mới</button><button onclick="resetKey('ALL')">Mở khóa tất cả Key</button><button class="danger" onclick="clearStats()">Xóa Logs</button><button onclick="logout()">Thoát</button></div></header>
<main><div class="tabs"><button id="tabBtn-overview" class="tab-btn active" onclick="switchTab('overview')">📊 Tổng quan & Keys</button><button id="tabBtn-config" class="tab-btn" onclick="switchTab('config')">⚙️ Cấu hình (Upstreams & Aliases)</button><button id="tabBtn-models" class="tab-btn" onclick="switchTab('models')">🤖 Models API <span id="modelsCountBadge" class="badge">-</span></button></div>

<div id="tab-overview" class="stack">
<div class="grid"><div class="card"><div class="stat-label">Tổng Requests</div><div class="stat-val" id="stReq">0</div><div class="stat-sub" id="stRate">Success: 100%</div></div><div class="card"><div class="stat-label">Failovers đã cứu</div><div class="stat-val" id="stFailover">0</div><div class="stat-sub" id="stErr">Errors: 0</div></div><div class="card"><div class="stat-label">Tokens</div><div class="stat-val" id="stTok">0</div><div class="stat-sub" id="stCache">In/Out/Cache</div></div><div class="card"><div class="stat-label">Keys / Cookies</div><div class="stat-val" id="stKeys">0/0</div><div class="stat-sub" id="stKv">KV: Off</div></div></div>
<div class="card"><div class="head"><div><h2>🎛️ Chế độ điều phối Upstream & Model</h2><div id="routingDesc" style="color:var(--muted);font-size:12px;margin-top:3px">Đang tải...</div></div><span id="routingBadge" class="badge ok">AUTO</span></div><div id="routingModeBtns" class="acts" style="margin-bottom:12px"></div><div id="routingModelOverrides" class="up-grid" style="margin-bottom:0"></div></div>
<div class="card"><div class="head"><h2>🔑 Sức khỏe Key, Anti-Ban RPD & Auto-Deploy Key/Cookie</h2></div><div class="wrap"><table><thead><tr><th>Upstream</th><th>Key / Cookie / OAuth</th><th>Trạng thái</th><th>Hôm nay</th><th>TTFB</th><th>OK/Lỗi</th><th>Lỗi gần nhất</th><th>Thao tác</th></tr></thead><tbody id="keysTbody"></tbody></table></div></div>
<div class="card"><div class="head"><h2>🎟️ Virtual Keys</h2><div class="acts"><input id="vkName" placeholder="Tên (vd: daitailoc-web)"><input id="vkRpm" type="number" min="0" value="30" style="width:80px"><button class="primary" onclick="createVK()">+ Tạo Key</button></div></div><div class="wrap"><table><thead><tr><th>Tên</th><th>Token</th><th>RPM</th><th>Trạng thái</th><th>Thao tác</th></tr></thead><tbody id="vkTbody"></tbody></table></div></div>
<div class="card"><div class="head"><h2>📜 Request Logs (100 gần nhất)</h2></div><div class="wrap"><table><thead><tr><th>Giờ</th><th>Client</th><th>Model</th><th>Upstream</th><th>Key</th><th>Status</th><th>TTFB</th><th>Tokens</th><th>Mode / Lỗi</th></tr></thead><tbody id="logsTbody"></tbody></table></div></div>
</div>

<div id="tab-config" class="stack hidden">
<div class="card">
  <div class="head">
    <div><h2>🧩 Quản lý UPSTREAM_CONFIG (Auto-Deploy Cloudflare)</h2><div style="color:var(--muted);font-size:12px;margin-top:3px">Thêm, sửa, xóa upstream/key/token — mỗi lần lưu sẽ tự ghi đè Secret UPSTREAM_CONFIG và deploy ngay.</div></div>
    <div class="acts"><button onclick="loadFullConfig()">↻ Tải lại</button><button onclick="openRawJsonModal()">📝 Edit Raw JSON</button><button class="primary" onclick="openUpstreamModal(-1)">+ Thêm Upstream</button></div>
  </div>
  <div class="wrap"><table><thead><tr><th>Tên</th><th>Loại</th><th>Priority</th><th>Base URL / Relay</th><th>Models</th><th>Keys</th><th>Fallbacks</th><th>Thao tác</th></tr></thead><tbody id="cfgUpstreamsTbody"></tbody></table></div>
</div>
<div class="card">
  <div class="head">
    <div><h2>🏷️ Quản lý MODEL_ALIASES (Auto-Deploy Cloudflare)</h2><div style="color:var(--muted);font-size:12px;margin-top:3px">Map tên model ngắn sang model thật (vd: <span class="mono">opus -> claude-opus-4-6 (claude-max)</span>).</div></div>
    <div class="acts"><input id="aliasKeyInput" placeholder="Tên alias (vd: opus)"><input id="aliasValInput" placeholder="Model đích (vd: claude-opus-4-6 (claude-max))" style="min-width:260px"><button class="primary" onclick="saveAliasItem()">+ Lưu Alias</button></div>
  </div>
  <div class="wrap"><table><thead><tr><th>Alias</th><th>Model đích</th><th>Thao tác</th></tr></thead><tbody id="cfgAliasesTbody"></tbody></table></div>
</div>
</div>

<div id="tab-models" class="stack hidden"><div class="card"><div class="head"><div><h2>🤖 Models API</h2><div id="modelsMeta" style="color:var(--muted);font-size:12px"></div></div><div class="acts"><select id="modelUpstreamFilter" onchange="renderModelsTable()"><option value="ALL">Tất cả</option></select><input id="modelSearchInput" placeholder="Tìm model..." oninput="renderModelsTable()"><button id="btnFetchModels" class="primary" onclick="loadAdminModels(true)">⚡ Fetch Live</button></div></div><div id="upstreamModelsCards" class="up-grid"></div><div class="wrap"><table><thead><tr><th>#</th><th>Raw ID</th><th>Display ID</th><th>Upstream</th><th>Nguồn</th><th>Copy</th></tr></thead><tbody id="modelsTbody"></tbody></table></div></div></div>
</main></div>

<div id="upstreamModal" class="modal-bg hidden"><div class="modal">
  <div class="head"><h2 id="upModalTitle">Thêm Upstream</h2><button onclick="closeUpstreamModal()">✕ Đóng</button></div>
  <div class="form-grid">
    <div class="field"><label>Name *</label><input id="f_name" placeholder="vd: claude-max"></div>
    <div class="field"><label>API Type</label><select id="f_apiType" onchange="onApiTypeChange()"><option value="chat">chat (OpenAI Chat)</option><option value="responses">responses (OpenAI Responses)</option><option value="anthropic">anthropic (Claude API Key)</option><option value="claude-oauth">claude-oauth (Claude Max OAuth Token)</option><option value="gemini-web">gemini-web (Cookie)</option></select></div>
    <div class="field"><label>Priority (nhỏ chạy trước)</label><input id="f_priority" type="number" value="1"></div>
    <div class="field"><label>Base URL *</label><input id="f_baseUrl" placeholder="https://api.anthropic.com/v1"></div>
    <div class="field"><label>Relay URL (tùy chọn)</label><input id="f_relayUrl" placeholder="https://relay-gweb.daitailoc.com"></div>
    <div class="field"><label>Relay Secret (tùy chọn)</label><input id="f_relaySecret" placeholder="dtl-relay-2026-secret"></div>
  </div>
  <div class="acts" style="margin-bottom:12px">
    <label class="chk"><input id="f_disableTool" type="checkbox"> disableToolEmulation</label>
    <label class="chk"><input id="f_stripSampling" type="checkbox"> stripSamplingParams</label>
  </div>
  <div class="form-grid">
    <div class="field"><label>Models (mỗi dòng 1 model)</label><textarea id="f_models" rows="4" placeholder="claude-opus-4-6&#10;claude-sonnet-4-6&#10;claude-haiku-4-5-20251001"></textarea></div>
    <div class="field"><label>Fallback Upstreams (cách nhau dấu phẩy)</label><input id="f_fallbacks" placeholder="gemini-web"></div>
  </div>
  <div class="field" style="margin-bottom:12px"><label>Keys / OAuth Tokens / Cookies (mỗi dòng 1 mục)</label><textarea id="f_keys" rows="4" placeholder="sk-ant-ort01-... (Refresh Token Claude Max) hoặc sk-..."></textarea></div>
  <div class="form-grid">
    <div class="field"><label>modelMap (JSON object)</label><textarea id="f_modelMap" rows="3" placeholder='{"from":"to"}'></textarea></div>
    <div class="field"><label>modelHeaders (JSON object)</label><textarea id="f_modelHeaders" rows="3" placeholder='{"model":"header"}'></textarea></div>
    <div class="field"><label>antiBan (JSON object)</label><textarea id="f_antiBan" rows="3" placeholder='{"minIntervalMs":3500}'></textarea></div>
    <div class="field"><label>headers tùy chỉnh (JSON object)</label><textarea id="f_headers" rows="3" placeholder='{"X-Custom":"1"}'></textarea></div>
  </div>
  <div class="acts" style="justify-content:flex-end;margin-top:12px"><button onclick="closeUpstreamModal()">Hủy</button><button id="btnSaveUp" class="primary" onclick="submitUpstreamForm()">💾 Lưu & Auto-Deploy lên Cloudflare</button></div>
</div></div>

<div id="rawJsonModal" class="modal-bg hidden"><div class="modal">
  <div class="head"><h2>📝 Edit Raw JSON — UPSTREAM_CONFIG</h2><button onclick="closeRawJsonModal()">✕ Đóng</button></div>
  <textarea id="rawJsonArea" rows="20"></textarea>
  <div class="acts" style="justify-content:flex-end;margin-top:12px"><button onclick="closeRawJsonModal()">Hủy</button><button id="btnSaveRaw" class="primary" onclick="submitRawJson()">💾 Validate & Deploy lên Cloudflare</button></div>
</div></div>

<div id="toast">Đã copy!</div><script>
let ADMIN_KEY=sessionStorage.getItem("gw_admin_key")||"",pollTimer=null,cachedModelsData=null,currentRouting={mode:"auto",onlyUpstream:"",modelOverrides:{}},lastRoutingKey="";
let cfgUpstreams=[],cfgAliases={},editingUpstreamIdx=-1;
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])),fmt=n=>Number(n||0).toLocaleString("en-US");
function toast(m){const e=document.getElementById("toast");e.textContent=m;e.classList.add("show");clearTimeout(window.__t);window.__t=setTimeout(()=>e.classList.remove("show"),3200);}
function copyAttr(b){navigator.clipboard.writeText(b.dataset.copy||"").then(()=>toast("Đã copy: "+b.dataset.copy));}
function switchTab(n){
  ["overview","config","models"].forEach(t=>{
    document.getElementById("tab-"+t).classList.toggle("hidden",t!==n);
    document.getElementById("tabBtn-"+t).classList.toggle("active",t===n);
  });
  if(n==="models"&&!cachedModelsData)loadAdminModels(false);
  if(n==="config")loadFullConfig();
}
const api=(p,o={})=>fetch(p,Object.assign({},o,{headers:Object.assign({"Authorization":"Bearer "+ADMIN_KEY,"Content-Type":"application/json"},o.headers||{})}));
async function doLogin(){ADMIN_KEY=document.getElementById("adminKeyInput").value.trim();if(await loadState()){sessionStorage.setItem("gw_admin_key",ADMIN_KEY);document.getElementById("loginBox").classList.add("hidden");document.getElementById("app").classList.remove("hidden");if(!pollTimer)pollTimer=setInterval(loadState,5000);}else document.getElementById("loginErr").textContent="Sai Admin Key.";}
function logout(){sessionStorage.removeItem("gw_admin_key");location.reload();}
async function loadState(){try{const r=await api("/admin/api/state");if(!r.ok)return false;renderState(await r.json());return true;}catch{return false;}}

function onApiTypeChange(){
  const t=document.getElementById("f_apiType").value;
  if(t==="claude-oauth"&&!document.getElementById("f_baseUrl").value.trim()){
    document.getElementById("f_baseUrl").value="https://api.anthropic.com/v1";
  }
}
async function loadFullConfig(){
  const r=await api("/admin/api/config");
  if(!r.ok)return alert("Không tải được cấu hình");
  const d=await r.json();
  cfgUpstreams=Array.isArray(d.upstreams)?d.upstreams:[];
  cfgAliases=d.aliases&&typeof d.aliases==="object"?d.aliases:{};
  renderConfigTab();
}
function renderConfigTab(){
  document.getElementById("cfgUpstreamsTbody").innerHTML=cfgUpstreams.map((u,i)=>'<tr><td><b>'+esc(u.name)+'</b></td><td><span class="badge">'+esc(u.apiType||'chat')+'</span></td><td class="mono">'+(u.priority??100)+'</td><td class="mono" style="max-width:260px;word-break:break-all">'+esc(u.baseUrl||'https://api.anthropic.com/v1')+(u.relayUrl?'<div style="color:#6ee7b7;font-size:11px">Relay: '+esc(u.relayUrl)+'</div>':'')+'</td><td class="mono">'+(Array.isArray(u.models)?u.models.length:0)+'</td><td class="mono">'+(Array.isArray(u.keys)?u.keys.length:0)+'</td><td class="mono">'+esc((u.fallbackUpstreams||[]).join(", ")||"-")+'</td><td class="acts"><button onclick="openUpstreamModal('+i+')">✏️ Sửa</button><button class="danger" onclick="deleteUpstream('+i+')">🗑️ Xóa</button></td></tr>').join("")||'<tr><td colspan="8">Chưa có upstream</td></tr>';
  const aliasRows=Object.entries(cfgAliases).map(([k,v])=>'<tr><td class="mono"><b>'+esc(k)+'</b></td><td class="mono">'+esc(v)+'</td><td class="acts"><button data-k="'+esc(k)+'" data-v="'+esc(v)+'" onclick="fillAliasForm(this)">✏️ Sửa</button><button class="danger" data-k="'+esc(k)+'" onclick="deleteAlias(this.dataset.k)">🗑️ Xóa</button></td></tr>');
  document.getElementById("cfgAliasesTbody").innerHTML=aliasRows.join("")||'<tr><td colspan="3">Chưa có alias nào</td></tr>';
}
function openUpstreamModal(idx){
  editingUpstreamIdx=idx;
  const u=idx>=0?cfgUpstreams[idx]:{};
  document.getElementById("upModalTitle").textContent=idx>=0?("Sửa Upstream: "+u.name):"Thêm Upstream mới";
  document.getElementById("f_name").value=u.name||"";
  document.getElementById("f_apiType").value=u.apiType||"chat";
  document.getElementById("f_priority").value=u.priority??(cfgUpstreams.length+1);
  document.getElementById("f_baseUrl").value=u.baseUrl||"";
  document.getElementById("f_relayUrl").value=u.relayUrl||"";
  document.getElementById("f_relaySecret").value=u.relaySecret||"";
  document.getElementById("f_disableTool").checked=Boolean(u.disableToolEmulation);
  document.getElementById("f_stripSampling").checked=Boolean(u.stripSamplingParams);
  document.getElementById("f_models").value=Array.isArray(u.models)?u.models.join("\\n"):"";
  document.getElementById("f_fallbacks").value=Array.isArray(u.fallbackUpstreams)?u.fallbackUpstreams.join(", "):"";
  document.getElementById("f_keys").value=Array.isArray(u.keys)?u.keys.join("\\n"):"";
  document.getElementById("f_modelMap").value=u.modelMap?JSON.stringify(u.modelMap,null,2):"";
  document.getElementById("f_modelHeaders").value=u.modelHeaders?JSON.stringify(u.modelHeaders,null,2):"";
  document.getElementById("f_antiBan").value=u.antiBan?JSON.stringify(u.antiBan,null,2):"";
  document.getElementById("f_headers").value=u.headers?JSON.stringify(u.headers,null,2):"";
  document.getElementById("upstreamModal").classList.remove("hidden");
}
function closeUpstreamModal(){document.getElementById("upstreamModal").classList.add("hidden");}
function parseOptJson(id,label){
  const raw=document.getElementById(id).value.trim();
  if(!raw)return undefined;
  try{const o=JSON.parse(raw);if(!o||typeof o!=="object"||Array.isArray(o))throw new Error();return o;}
  catch{throw new Error("Trường "+label+" phải là JSON object hợp lệ!");}
}
async function submitUpstreamForm(){
  try{
    const name=document.getElementById("f_name").value.trim();
    const apiType=document.getElementById("f_apiType").value;
    const baseUrl=document.getElementById("f_baseUrl").value.trim()||(apiType==="claude-oauth"?"https://api.anthropic.com/v1":"");
    if(!name||!baseUrl)return alert("Cần nhập đủ Name và Base URL!");
    const obj={
      name,
      baseUrl,
      apiType,
      priority:Number(document.getElementById("f_priority").value||100),
      models:document.getElementById("f_models").value.split(/\\r?\\n/).map(s=>s.trim()).filter(Boolean),
      keys:document.getElementById("f_keys").value.split(/\\r?\\n/).map(s=>s.trim()).filter(Boolean)
    };
    const relayUrl=document.getElementById("f_relayUrl").value.trim();
    const relaySecret=document.getElementById("f_relaySecret").value.trim();
    if(relayUrl)obj.relayUrl=relayUrl;
    if(relaySecret)obj.relaySecret=relaySecret;
    if(document.getElementById("f_disableTool").checked)obj.disableToolEmulation=true;
    if(document.getElementById("f_stripSampling").checked)obj.stripSamplingParams=true;
    const fbs=document.getElementById("f_fallbacks").value.split(",").map(s=>s.trim()).filter(Boolean);
    if(fbs.length)obj.fallbackUpstreams=fbs;
    const mm=parseOptJson("f_modelMap","modelMap");if(mm)obj.modelMap=mm;
    const mh=parseOptJson("f_modelHeaders","modelHeaders");if(mh)obj.modelHeaders=mh;
    const ab=parseOptJson("f_antiBan","antiBan");if(ab)obj.antiBan=ab;
    const hd=parseOptJson("f_headers","headers");if(hd)obj.headers=hd;

    const next=cfgUpstreams.slice();
    if(editingUpstreamIdx>=0)next[editingUpstreamIdx]=obj;else next.push(obj);
    await pushUpstreamsToCF(next,"btnSaveUp");
    closeUpstreamModal();
  }catch(e){alert(e.message||String(e));}
}
async function deleteUpstream(idx){
  const u=cfgUpstreams[idx];
  if(!u||!confirm("Xóa upstream '"+u.name+"' và auto-deploy lên Cloudflare?"))return;
  const next=cfgUpstreams.filter((_,i)=>i!==idx);
  if(!next.length)return alert("Phải giữ lại ít nhất 1 upstream!");
  await pushUpstreamsToCF(next);
}
function openRawJsonModal(){
  document.getElementById("rawJsonArea").value=JSON.stringify(cfgUpstreams,null,2);
  document.getElementById("rawJsonModal").classList.remove("hidden");
}
function closeRawJsonModal(){document.getElementById("rawJsonModal").classList.add("hidden");}
async function submitRawJson(){
  let parsed;
  try{parsed=JSON.parse(document.getElementById("rawJsonArea").value);}catch(e){return alert("JSON lỗi cú pháp: "+e.message);}
  await pushUpstreamsToCF(parsed,"btnSaveRaw");
  closeRawJsonModal();
}
async function pushUpstreamsToCF(list,btnId){
  const btn=btnId?document.getElementById(btnId):null;
  if(btn)btn.disabled=true;
  try{
    const r=await api("/admin/api/config/upstreams",{method:"POST",body:JSON.stringify({upstreams:list})});
    const d=await r.json();
    if(!r.ok||!d.ok)return alert(d.error||"Lỗi deploy UPSTREAM_CONFIG");
    cfgUpstreams=list;
    renderConfigTab();
    toast("Đã lưu UPSTREAM_CONFIG & auto-deploy lên Cloudflare!");
    setTimeout(loadState,1500);
  }finally{if(btn)btn.disabled=false;}
}
function fillAliasForm(b){
  document.getElementById("aliasKeyInput").value=b.dataset.k||"";
  document.getElementById("aliasValInput").value=b.dataset.v||"";
}
async function saveAliasItem(){
  const k=document.getElementById("aliasKeyInput").value.trim();
  const v=document.getElementById("aliasValInput").value.trim();
  if(!k||!v)return alert("Nhập đủ tên alias và model đích!");
  const next=Object.assign({},cfgAliases);
  next[k]=v;
  await pushAliasesToCF(next);
  document.getElementById("aliasKeyInput").value="";
  document.getElementById("aliasValInput").value="";
}
async function deleteAlias(k){
  if(!confirm("Xóa alias '"+k+"' và auto-deploy?"))return;
  const next=Object.assign({},cfgAliases);
  delete next[k];
  await pushAliasesToCF(next);
}
async function pushAliasesToCF(obj){
  const r=await api("/admin/api/config/aliases",{method:"POST",body:JSON.stringify({aliases:obj})});
  const d=await r.json();
  if(!r.ok||!d.ok)return alert(d.error||"Lỗi deploy MODEL_ALIASES");
  cfgAliases=obj;
  renderConfigTab();
  toast("Đã lưu MODEL_ALIASES & auto-deploy lên Cloudflare!");
  setTimeout(loadState,1500);
}

async function loadAdminModels(rf){const b=document.getElementById("btnFetchModels");b.disabled=true;try{const r=await api("/admin/api/models"+(rf?"?refresh=1":""));if(!r.ok)return;cachedModelsData=await r.json();document.getElementById("modelsCountBadge").textContent=cachedModelsData.totalModels||0;document.getElementById("modelsMeta").textContent="Tổng "+(cachedModelsData.totalModels||0)+" models";const s=document.getElementById("modelUpstreamFilter");s.innerHTML='<option value="ALL">Tất cả</option>'+(cachedModelsData.upstreams||[]).map(u=>'<option value="'+esc(u.name)+'">'+esc(u.name)+' ('+u.count+')</option>').join("");document.getElementById("upstreamModelsCards").innerHTML=(cachedModelsData.upstreams||[]).map(u=>'<div class="up-card"><b>'+esc(u.name)+'</b> <span class="badge '+(u.status==="live"?"ok":"warn")+'">'+u.status+'</span><div class="mono" style="color:var(--muted)">'+esc(u.baseUrl)+'</div><div style="font-size:12px;margin-top:6px">Models: <b>'+u.count+'</b> | '+u.latencyMs+'ms</div></div>').join("");renderModelsTable();}finally{b.disabled=false;}}
function renderModelsTable(){const up=document.getElementById("modelUpstreamFilter").value,q=document.getElementById("modelSearchInput").value.trim().toLowerCase();const list=(cachedModelsData?.models||[]).filter(m=>(up==="ALL"||m.upstream===up)&&(!q||m.rawId.toLowerCase().includes(q)||m.displayId.toLowerCase().includes(q)));document.getElementById("modelsTbody").innerHTML=list.map((m,i)=>'<tr><td class="mono">'+(i+1)+'</td><td class="mono"><b>'+esc(m.rawId)+'</b></td><td class="mono">'+esc(m.displayId)+'</td><td>'+esc(m.upstream)+'</td><td><span class="badge ok">'+m.source+'</span></td><td><button data-copy="'+esc(m.displayId)+'" onclick="copyAttr(this)">Copy</button></td></tr>').join("")||'<tr><td colspan="6">Trống</td></tr>';}
function renderRoutingUI(d){
  currentRouting=d.routing||{mode:"auto",onlyUpstream:"",modelOverrides:{}};
  const rBadge=document.getElementById("routingBadge"),rDesc=document.getElementById("routingDesc"),ups=d.upstreams||[];
  if(currentRouting.mode==="round_robin"){rBadge.className="badge warn";rBadge.textContent="ROUND-ROBIN";rDesc.textContent="Chia luân phiên 1-1 giữa các upstream (lỗi bên nào tự dự phòng bên còn lại).";}
  else if(currentRouting.mode==="only"&&currentRouting.onlyUpstream){rBadge.className="badge ok";rBadge.textContent="ONLY: "+currentRouting.onlyUpstream;rDesc.textContent="Ép 100% request chạy qua "+currentRouting.onlyUpstream;}
  else{rBadge.className="badge ok";rBadge.textContent="AUTO";rDesc.textContent="Ưu tiên theo priority trong UPSTREAM_CONFIG.";}
  const rKey=JSON.stringify({r:currentRouting,u:ups.map(x=>[x.name,x.models||[]])});
  if(rKey===lastRoutingKey)return;
  lastRoutingKey=rKey;
  let btns='<button class="'+(currentRouting.mode==="auto"?"primary":"")+'" data-mode="auto" data-up="" onclick="setRoutingBtn(this)">⚡ Ưu tiên mặc định (Auto)</button>';
  if(ups.length>1)btns+='<button class="'+(currentRouting.mode==="round_robin"?"primary":"")+'" data-mode="round_robin" data-up="" onclick="setRoutingBtn(this)">🔄 Luân phiên (Round-Robin)</button>';
  for(const u of ups){const act=currentRouting.mode==="only"&&currentRouting.onlyUpstream===u.name;btns+='<button class="'+(act?"primary":"")+'" data-mode="only" data-up="'+esc(u.name)+'" onclick="setRoutingBtn(this)">🎯 Chỉ '+esc(u.name)+'</button>';}
  document.getElementById("routingModeBtns").innerHTML=btns;
  document.getElementById("routingModelOverrides").innerHTML=ups.map(u=>{
    const sel=(currentRouting.modelOverrides||{})[u.name]||"";
    const opts=['<option value="">Theo client (mặc định)</option>'].concat((u.models||[]).map(m=>'<option value="'+esc(m)+'"'+(sel===m?' selected':'')+'>'+esc(m)+'</option>')).join("");
    return '<div class="up-card"><div style="font-size:12px;color:var(--muted);margin-bottom:6px">Model ép dùng cho <b style="color:var(--text)">'+esc(u.name)+'</b></div><select style="width:100%" data-up="'+esc(u.name)+'" onchange="setModelOverrideEl(this)">'+opts+'</select></div>';
  }).join("");
}
async function saveRouting(next){const r=await api("/admin/api/routing",{method:"POST",body:JSON.stringify(next)});const txt=await r.text();let d=null;try{d=JSON.parse(txt);}catch{}if(r.ok&&d&&d.ok){lastRoutingKey="";toast("Đã cập nhật chế độ chạy!");loadState();}else alert((d&&d.error)||("HTTP "+r.status+": "+txt.slice(0,180)));}
function setRoutingBtn(b){saveRouting({mode:b.dataset.mode||"auto",onlyUpstream:b.dataset.up||"",modelOverrides:currentRouting.modelOverrides||{}});}
function setModelOverrideEl(el){const ov=Object.assign({},currentRouting.modelOverrides||{});if(el.value)ov[el.dataset.up]=el.value;else delete ov[el.dataset.up];saveRouting({mode:currentRouting.mode||"auto",onlyUpstream:currentRouting.onlyUpstream||"",modelOverrides:ov});}
function renderState(d){
  document.getElementById("verBadge").textContent="v"+d.version;
  document.getElementById("storageBadge").textContent=d.storageMode;
  const cfB=document.getElementById("cfDeployBadge");
  cfB.textContent=d.cfAutoDeploy?"CF Auto-Deploy: ON":"CF Auto-Deploy: OFF";
  cfB.className="badge "+(d.cfAutoDeploy?"ok":"warn");
  const st=d.stats||{};
  document.getElementById("stReq").textContent=fmt(st.requests);
  document.getElementById("stRate").textContent="Success: "+(st.requests?((st.success/st.requests)*100).toFixed(1):"100.0")+"%";
  document.getElementById("stFailover").textContent=fmt(st.failovers);
  document.getElementById("stErr").textContent="Errors: "+fmt(st.errors);
  document.getElementById("stTok").textContent=fmt((st.inputTokens||0)+(st.outputTokens||0));
  document.getElementById("stCache").textContent="In "+fmt(st.inputTokens)+" | Out "+fmt(st.outputTokens)+" | Cache "+fmt(st.cachedTokens);
  document.getElementById("stKv").textContent="KV: "+(d.kvEnabled?"ON":"OFF");
  renderRoutingUI(d);
  let tot=0,ok=0,kr=[];
  for(const u of d.upstreams||[])for(const k of u.keys||[]){
    tot++;
    const rem=Math.max(0,Math.ceil((k.cooldownUntil-d.now)/1000));
    let b='<span class="badge ok">HEALTHY</span>';
    if(rem>0)b=rem>300?'<span class="badge err">COOLDOWN '+Math.ceil(rem/60)+'m</span>':'<span class="badge warn">COOLDOWN '+rem+'s</span>';
    else ok++;
    const tag=k.cookieSource==="admin-hotswap"?' <span class="badge ok">HOT</span>':k.cookieSource==="auto-refresh"?' <span class="badge ok">AUTO-REFRESH</span>':'';
    const actionBtn=k.apiType==="gemini-web"
      ?'<button data-id="'+esc(k.keyId)+'" onclick="hotSwap(this.dataset.id)">🔄 Cookie</button>'
      :'<button data-id="'+esc(k.keyId)+'" onclick="editKey(this.dataset.id)">✏️ Sửa Key</button>';
    kr.push('<tr><td><b>'+esc(u.name)+'</b> <span class="badge">'+esc(u.apiType)+'</span></td><td class="mono">'+esc(k.keyMask)+tag+'</td><td>'+b+'</td><td class="mono">'+(k.apiType==="gemini-web"?(k.dailyUsed+'/'+k.dailyLimit):'-')+'</td><td class="mono">'+(k.ewmaTtfbMs?k.ewmaTtfbMs+'ms':'-')+'</td><td class="mono">'+k.okCount+'/'+k.errCount+'</td><td style="color:var(--muted);max-width:220px;overflow:hidden;text-overflow:ellipsis">'+esc(k.lastError||'-')+'</td><td class="acts"><button data-id="'+esc(k.keyId)+'" onclick="resetKey(this.dataset.id)">Unblock</button>'+actionBtn+'</td></tr>');
  }
  document.getElementById("stKeys").textContent=ok+"/"+tot+" sống";
  document.getElementById("keysTbody").innerHTML=kr.join("")||'<tr><td colspan="8">Trống</td></tr>';
  document.getElementById("vkTbody").innerHTML=Object.entries(d.virtualKeys||{}).map(([t,v])=>'<tr><td><b>'+esc(v.name)+'</b></td><td class="mono">'+esc(t)+' <button data-copy="'+esc(t)+'" onclick="copyAttr(this)">Copy</button></td><td class="mono">'+(v.rpm||'∞')+'</td><td><span class="badge '+(v.enabled?'ok':'err')+'">'+(v.enabled?'ON':'OFF')+'</span></td><td class="acts"><button data-act="toggle" data-tok="'+esc(t)+'" onclick="vkAct(this.dataset.act,this.dataset.tok)">Bật/Tắt</button><button class="danger" data-act="delete" data-tok="'+esc(t)+'" onclick="vkAct(this.dataset.act,this.dataset.tok)">Xóa</button></td></tr>').join("")||'<tr><td colspan="5">Chưa có</td></tr>';
  document.getElementById("logsTbody").innerHTML=(d.logs||[]).map(l=>'<tr><td class="mono">'+new Date(l.ts).toLocaleTimeString("vi-VN")+'</td><td>'+esc(l.client)+'</td><td class="mono">'+esc(l.model)+'</td><td>'+esc(l.upstream)+(l.failovers?' <span class="badge warn">+'+l.failovers+'</span>':'')+'</td><td class="mono">'+esc(l.keyMask)+'</td><td><span class="badge '+(l.status<300&&!l.error?'ok':'err')+'">'+l.status+'</span></td><td class="mono">'+(l.ttfbMs||0)+'ms</td><td class="mono">'+fmt(l.inputTokens)+'/'+fmt(l.outputTokens)+'/'+fmt(l.cachedTokens)+'</td><td style="color:var(--muted)">'+esc(l.error||l.mode)+'</td></tr>').join("")||'<tr><td colspan="9">Chưa có log</td></tr>';
}
async function resetKey(id){await api("/admin/api/reset-key",{method:"POST",body:JSON.stringify({keyId:id})});toast("Đã mở khóa!");loadState();}
async function hotSwap(id){
  const c=prompt("Dán Cookie Gemini mới (__Secure-1PSID=...; __Secure-1PSIDTS=...; __Secure-1PSIDCC=...):");
  if(!c||!c.trim())return;
  const r=await api("/admin/api/update-cookie",{method:"POST",body:JSON.stringify({keyId:id,cookie:c.trim()})});
  const d=await r.json();
  if(d.ok){
    toast(d.syncedToCloudflare?"Đã đổi Cookie & auto-deploy lên Cloudflare!":"Đã hot-swap Cookie (chưa sync CF: "+(d.cfNote||"")+")");
    loadState();
  }else alert(d.error||"Lỗi");
}
async function editKey(id){
  const k=prompt("Nhập API Key / OAuth Token mới (tự lưu & auto-deploy lên Cloudflare):");
  if(!k||!k.trim())return;
  const r=await api("/admin/api/edit-key",{method:"POST",body:JSON.stringify({keyId:id,newKey:k.trim()})});
  const d=await r.json();
  if(d.ok){
    toast("Đã cập nhật Key/Token & auto-deploy lên Cloudflare!");
    setTimeout(loadState,1500);
  }else alert(d.error||"Lỗi");
}
async function createVK(){await api("/admin/api/virtual-keys",{method:"POST",body:JSON.stringify({action:"create",name:document.getElementById("vkName").value.trim()||"client",rpm:Number(document.getElementById("vkRpm").value||0)})});document.getElementById("vkName").value="";loadState();}
async function vkAct(a,t){await api("/admin/api/virtual-keys",{method:"POST",body:JSON.stringify({action:a,token:t})});loadState();}
async function clearStats(){if(confirm("Xóa toàn bộ logs?")){await api("/admin/api/clear-stats",{method:"POST"});loadState();}}
(async()=>{if(await loadState()){document.getElementById("loginBox").classList.add("hidden");document.getElementById("app").classList.remove("hidden");pollTimer=setInterval(loadState,5000);}})();
</script></body></html>`;
}

// ============================================================================
// GEMINI WEB EDGE-FETCH ADAPTER
// ============================================================================
const TOOL_OPEN_TAG = "<tool_call>";
const TOOL_CLOSE_TAG = "</tool_call>";

async function geminiLowLevelFetch(targetUrl, { method, headers, body = undefined, signal }, upstream) {
  if (upstream?.relayUrl) {
    const relayHeaders = {
      "Content-Type": headers["Content-Type"] || "text/plain;charset=UTF-8",
      "X-Target-Url": targetUrl,
      "X-Target-Method": method,
      "X-Target-Headers": JSON.stringify(headers)
    };
    if (upstream.relaySecret) relayHeaders["X-Relay-Secret"] = String(upstream.relaySecret);
    const res = await fetch(upstream.relayUrl, { method: "POST", headers: relayHeaders, body: body ?? "", signal, redirect: "manual" });
    const relaySetCookies = (() => { try { return JSON.parse(res.headers.get("X-Upstream-Set-Cookie") || "[]"); } catch { return []; } })();
    const relayLoc = res.headers.get("X-Upstream-Location") || res.headers.get("location") || "";
    const status = Number(res.headers.get("X-Upstream-Status")) || res.status;
    return { res, status, location: relayLoc, setCookies: relaySetCookies };
  }

  const res = await fetch(targetUrl, { method, headers, body, signal, redirect: "manual" });
  const setCookies = typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [];
  return { res, status: res.status, location: res.headers.get("location") || "", setCookies };
}

function sanitizeCookieString(raw) {
  return String(raw || "")
    .replace(/^cookie\s*:\s*/i, "")
    .replace(/^["']|["']$/g, "")
    .replace(/[\r\n]+/g, "; ")
    .trim();
}

async function fetchGeminiSessionFromEdge(startCookie, userAgent, sessionTtlMs, upstream, signal) {
  let activeCookie = sanitizeCookieString(startCookie);
  let targetUrl = "https://gemini.google.com/app";
  let lastRes = null, lastStatus = 0;

  for (let hop = 0; hop < 6; hop++) {
    const { res, status, location, setCookies } = await geminiLowLevelFetch(targetUrl, {
      method: "GET",
      headers: {
        "User-Agent": userAgent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "vi-VN,vi;q=0.9,en-US;q=0.8,en;q=0.7",
        "Cookie": activeCookie
      },
      signal
    }, upstream);

    lastRes = res; lastStatus = status;
    if (setCookies.length > 0) activeCookie = mergeCookieHeader(activeCookie, setCookies);

    if (status >= 300 && status < 400) {
      await res.body?.cancel?.().catch(() => {});
      if (/google\.com\/sorry/i.test(location)) return { error: "Google chặn IP bằng CAPTCHA (/sorry/)", status: 429, cookie: activeCookie };
      const isPassiveCheck = /accounts\.google\.com\/ServiceLogin.*passive=/i.test(location) || /RotateCookies/i.test(location);
      if (/accounts\.google\.com/i.test(location) && !isPassiveCheck) return { error: `Cookie bị từ chối (redirect -> ${location.slice(0, 120)})`, status: 401, cookie: activeCookie };
      if (!location) break;
      targetUrl = new URL(location, targetUrl).toString();
      continue;
    }
    break;
  }

  const html = lastRes ? await lastRes.text() : "";
  if (/google\.com\/sorry|g-recaptcha|unusual traffic/i.test(html.slice(0, 8000))) return { error: "Google trả trang CAPTCHA (/sorry/)", status: 429, cookie: activeCookie };
  const snlm0e = html.match(/"SNlM0e":"([^"]+)"/)?.[1] || "";
  const bl = html.match(/"cfb2h":"([^"]+)"/)?.[1] || html.match(/(boq_assistant-bard-web-server_[a-zA-Z0-9._-]+)/)?.[1] || "";
  const fsid = html.match(/"FdrFJe":"([^"]+)"/)?.[1] || "";
  if (!snlm0e) return { error: `Không lấy được SNlM0e (HTTP ${lastStatus}, url=${targetUrl.slice(0, 80)})`, status: 401, cookie: activeCookie };

  return {
    cookie: activeCookie,
    session: { snlm0e, bl, fsid, reqId: Math.floor(100000 + Math.random() * 800000), expiresAt: Date.now() + (sessionTtlMs || GEMINI_DEFAULT_ANTIBAN.sessionTtlMs) }
  };
}

async function callGeminiWebUpstream({ env, ctx, upstream, cookieStr, keyId, model, chatPayload, signal, forceQueue = false }) {
  const baseAntiBan = resolveGeminiAntiBan(upstream);
  const antiBan = forceQueue ? { ...baseAntiBan, failFastOnBusy: false, maxConcurrentQueue: Math.max(baseAntiBan.maxConcurrentQueue || 2, 6) } : baseAntiBan;
  const tools = (!upstream?.disableToolEmulation && Array.isArray(chatPayload?.tools) && chatPayload.tools.length > 0 && chatPayload?.tool_choice !== "none") ? chatPayload.tools : [];
  const prepared = prepareGeminiPromptData(chatPayload, tools, antiBan.maxPromptChars);
  const sessionKey = String(chatPayload?.user || chatPayload?.prompt_cache_key || "").trim();
  const stream = Boolean(chatPayload?.stream);
  const ua = upstream?.userAgent || GEMINI_WEB_DEFAULT_UA;
  const modelHeader = upstream?.modelHeaders?.[model] || "";
  const stub = getDOStub(env);

  let acq = { ok: true, cookie: cookieStr, session: null, reqId: Math.floor(100000 + Math.random() * 800000), convMeta: ["", "", ""], outgoingPrompt: prepared.fullPrompt, threadKey: "", faqCacheKey: "" };
  if (stub) {
    const acqRes = await stub.fetch("https://do.internal/gemini-web/acquire", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ keyId, fallbackCookie: cookieStr, model, sessionKey, prepared, antiBan }),
      signal
    });
    if (!acqRes.ok) return acqRes;
    acq = await acqRes.json();
    if (acq.cached) return buildCachedGeminiResponse(acq.cached, model, stream, antiBan.stripReasoning);
  }

  let activeCookie = acq.cookie || cookieStr;
  let activeSession = acq.session;
  let released = false;

  const releaseDO = (extra = {}) => {
    if (released || !stub) return;
    released = true;
    const req = stub.fetch("https://do.internal/gemini-web/release", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ keyId, cookie: activeCookie, session: activeSession, ...extra })
    }).catch(() => {});
    if (ctx) ctx.waitUntil(req);
  };

  try {
    let usedCachedSession = Boolean(activeSession?.snlm0e);
    if (!usedCachedSession) {
      const sessRes = await fetchGeminiSessionFromEdge(activeCookie, ua, antiBan.sessionTtlMs, upstream, signal);
      if (sessRes.cookie) activeCookie = sessRes.cookie;
      if (sessRes.error) { releaseDO({ clearSession: true }); return Response.json({ error: { message: sessRes.error, type: "gemini_web_auth_error" } }, { status: sessRes.status || 401 }); }
      activeSession = sessRes.session;
    }

    const sendGenerate = async (sess, reqIdVal) => {
      const qs = new URLSearchParams({ hl: "vi", _reqid: String(reqIdVal), rt: "c" });
      if (sess.bl) qs.set("bl", sess.bl);
      if (sess.fsid) qs.set("f.sid", sess.fsid);
      const innerReq = JSON.stringify([[acq.outgoingPrompt], null, acq.convMeta || ["", "", ""]]);
      const form = new URLSearchParams({ at: sess.snlm0e, "f.req": JSON.stringify([null, innerReq]) });
      const headers = {
        "User-Agent": ua,
        "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
        "Accept": "*/*",
        "Accept-Language": "vi-VN,vi;q=0.9,en-US;q=0.8,en;q=0.7",
        "Origin": "https://gemini.google.com",
        "Referer": "https://gemini.google.com/app",
        "X-Same-Domain": "1",
        "Sec-Fetch-Site": "same-origin",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Dest": "empty",
        "Cookie": activeCookie
      };
      if (modelHeader) headers["x-goog-ext-525001261-jspb"] = modelHeader;
      return geminiLowLevelFetch(`https://gemini.google.com/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate?${qs}`, { method: "POST", headers, body: form.toString(), signal }, upstream);
    };

    let gen = await sendGenerate(activeSession, acq.reqId);
    if (gen.setCookies.length > 0) activeCookie = mergeCookieHeader(activeCookie, gen.setCookies);

    if ((gen.status === 400 || gen.status === 405) && usedCachedSession) {
      await gen.res.body?.cancel?.().catch(() => {});
      const sessRes = await fetchGeminiSessionFromEdge(activeCookie, ua, antiBan.sessionTtlMs, upstream, signal);
      if (sessRes.cookie) activeCookie = sessRes.cookie;
      if (sessRes.error) { releaseDO({ clearSession: true }); return Response.json({ error: { message: sessRes.error, type: "gemini_web_auth_error" } }, { status: sessRes.status || 401 }); }
      activeSession = sessRes.session;
      gen = await sendGenerate(activeSession, activeSession.reqId + 100000);
      if (gen.setCookies.length > 0) activeCookie = mergeCookieHeader(activeCookie, gen.setCookies);
    }

    if (gen.status >= 300 && gen.status < 400) {
      await gen.res.body?.cancel?.().catch(() => {});
      const isSorry = /google\.com\/sorry/i.test(gen.location);
      releaseDO({ clearSession: !isSorry });
      return Response.json({ error: { message: isSorry ? "Google chặn IP bằng CAPTCHA (/sorry/)" : `Gemini redirect (${gen.location.slice(0, 80)})`, type: isSorry ? "gemini_captcha" : "gemini_web_auth_error" } }, { status: isSorry ? 429 : 401 });
    }

    if (gen.status < 200 || gen.status >= 300 || !gen.res.body) {
      const rawErr = await gen.res.text().catch(() => "");
      const cleanErr = rawErr.replace(/<style[\s\S]*?<\/style>/gi, "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().slice(0, 220);
      releaseDO({ clearSession: gen.status === 401 || gen.status === 403 || gen.status === 405 });
      return Response.json({ error: { message: `Gemini Web HTTP ${gen.status} [bl=${activeSession?.bl ? "ok" : "EMPTY"}, cached=${usedCachedSession}]: ${cleanErr}`, type: "gemini_web_upstream_error" } }, { status: gen.status >= 400 ? gen.status : 502 });
    }

    if (!stream) {
      const rawText = await gen.res.text();
      if (/google\.com\/sorry|unusual traffic/i.test(rawText.slice(0, 4000))) { releaseDO(); return Response.json({ error: { message: "Google trả CAPTCHA (/sorry/)", type: "gemini_captcha" } }, { status: 429 }); }
      const { text, reasoning, meta, error } = parseGeminiWebFullBody(rawText);
      if (error) { releaseDO(); return Response.json({ error: { message: error, type: "gemini_web_parse_error" } }, { status: 502 }); }
      releaseDO({ threadKey: acq.threadKey, meta, sysHash: prepared.sysHash, msgCount: prepared.msgCount, threadTtlMs: antiBan.threadTtlMs, faqCacheKey: acq.faqCacheKey, faqText: text, faqReasoning: reasoning, cacheFaqTtlMs: antiBan.cacheFaqTtlMs });

      let finalContent = text, toolCalls = [];
      if (tools.length > 0) { const p = extractToolCallsFromFullText(text); finalContent = p.content; toolCalls = p.toolCalls; }
      const msg = { role: "assistant", content: finalContent || (toolCalls.length ? null : "") };
      if (reasoning && !antiBan.stripReasoning) msg.reasoning_content = reasoning;
      if (toolCalls.length) msg.tool_calls = toolCalls;
      return Response.json({ id: `chatcmpl_gweb_${Date.now()}`, object: "chat.completion", created: Math.floor(Date.now() / 1000), model, choices: [{ index: 0, message: msg, finish_reason: toolCalls.length ? "tool_calls" : "stop" }], usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 } });
    }

    const encoder = new TextEncoder(), decoder = new TextDecoder(), reader = gen.res.body.getReader();
    const chatId = `chatcmpl_gweb_${Date.now()}`, created = Math.floor(Date.now() / 1000);
    const hasTools = tools.length > 0;

    const sseStream = new ReadableStream({
      async start(controller) {
        let buffer = "", lastText = "", lastReasoning = "", latestMeta = null, emittedAny = false, pendingText = "", inToolCall = false, toolCallIndex = 0;
        const sendDelta = (delta, finishReason = null) => controller.enqueue(encoder.encode(`data: ${JSON.stringify({ id: chatId, object: "chat.completion.chunk", created, model, choices: [{ index: 0, delta, finish_reason: finishReason }] })}\n\n`));
        const emitTool = (pt) => { const i = toolCallIndex++; emittedAny = true; sendDelta({ tool_calls: [{ index: i, id: `call_gweb_${Date.now()}_${i}`, type: "function", function: { name: pt.name, arguments: pt.arguments } }] }); };
        const drain = (isEOF = false) => {
          if (!hasTools) { if (pendingText) { emittedAny = true; sendDelta({ content: pendingText }); pendingText = ""; } return; }
          while (pendingText.length > 0) {
            if (!inToolCall) {
              const oi = pendingText.indexOf(TOOL_OPEN_TAG);
              if (oi !== -1) { const b = pendingText.slice(0, oi); if (b) { emittedAny = true; sendDelta({ content: b }); } pendingText = pendingText.slice(oi + TOOL_OPEN_TAG.length); inToolCall = true; continue; }
              if (isEOF) { if (pendingText.trim() || toolCallIndex === 0) { emittedAny = true; sendDelta({ content: pendingText }); } pendingText = ""; break; }
              const safeLen = pendingText.length - getPartialTagSuffixLength(pendingText, TOOL_OPEN_TAG);
              if (safeLen > 0) { emittedAny = true; sendDelta({ content: pendingText.slice(0, safeLen) }); pendingText = pendingText.slice(safeLen); }
              break;
            } else {
              const ci = pendingText.indexOf(TOOL_CLOSE_TAG);
              if (ci !== -1) { const ins = pendingText.slice(0, ci); pendingText = pendingText.slice(ci + TOOL_CLOSE_TAG.length); inToolCall = false; const pt = parseSingleToolCallPayload(ins); if (pt) emitTool(pt); else { emittedAny = true; sendDelta({ content: `${TOOL_OPEN_TAG}${ins}${TOOL_CLOSE_TAG}` }); } continue; }
              if (isEOF) { const pt = parseSingleToolCallPayload(pendingText); if (pt) emitTool(pt); else if (pendingText) { emittedAny = true; sendDelta({ content: `${TOOL_OPEN_TAG}${pendingText}` }); } pendingText = ""; inToolCall = false; break; }
              break;
            }
          }
        };
        const processLine = (line) => {
          const ex = extractTextFromGeminiLine(line);
          if (!ex) return;
          if (ex.meta?.cid) latestMeta = ex.meta;
          if (!antiBan.stripReasoning && ex.reasoning && ex.reasoning.length > lastReasoning.length) {
            const rd = ex.reasoning.startsWith(lastReasoning) ? ex.reasoning.slice(lastReasoning.length) : ex.reasoning;
            lastReasoning = ex.reasoning;
            if (rd) { emittedAny = true; sendDelta({ reasoning_content: rd }); }
          }
          if (ex.text && ex.text.length > lastText.length) {
            const td = ex.text.startsWith(lastText) ? ex.text.slice(lastText.length) : ex.text;
            lastText = ex.text;
            if (td) { pendingText += td; drain(false); }
          }
        };
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            const lines = buffer.split("\n"); buffer = lines.pop() || "";
            for (const l of lines) processLine(l);
          }
          if (buffer.trim()) processLine(buffer);
          drain(true);
          if (!emittedAny) {
            releaseDO();
            controller.enqueue(encoder.encode(`data: ${JSON.stringify({ error: { message: "Gemini Web không trả về nội dung (cookie hết hạn hoặc bị chặn)" } })}\n\n`));
          } else {
            releaseDO({ threadKey: acq.threadKey, meta: latestMeta, sysHash: prepared.sysHash, msgCount: prepared.msgCount, threadTtlMs: antiBan.threadTtlMs, faqCacheKey: acq.faqCacheKey, faqText: lastText, faqReasoning: lastReasoning, cacheFaqTtlMs: antiBan.cacheFaqTtlMs });
            sendDelta({}, toolCallIndex > 0 ? "tool_calls" : "stop");
            controller.enqueue(encoder.encode("data: [DONE]\n\n"));
          }
        } catch (e) {
          releaseDO();
          controller.enqueue(encoder.encode(`data: ${JSON.stringify({ error: { message: e?.message || "Gemini Web stream error" } })}\n\n`));
        } finally {
          releaseDO();
          controller.close();
        }
      },
      async cancel() { releaseDO(); await reader.cancel().catch(() => {}); }
    });

    return new Response(sseStream, { status: 200, headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache, no-transform" } });
  } catch (err) {
    releaseDO();
    return Response.json({ error: { message: err?.message || "Gemini Web error", type: "gemini_web_error" } }, { status: 502 });
  }
}

function buildCachedGeminiResponse(cachedEntry, model, stream, stripReasoning) {
  const chatId = `chatcmpl_gweb_cache_${Date.now()}`, created = Math.floor(Date.now() / 1000), r = stripReasoning ? "" : (cachedEntry.reasoning || "");
  if (!stream) {
    const msg = { role: "assistant", content: cachedEntry.text || "" }; if (r) msg.reasoning_content = r;
    return Response.json({ id: chatId, object: "chat.completion", created, model, choices: [{ index: 0, message: msg, finish_reason: "stop" }], usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 } }, { headers: { "X-Gemini-Cache": "HIT" } });
  }
  const chunks = [];
  if (r) chunks.push(`data: ${JSON.stringify({ id: chatId, object: "chat.completion.chunk", created, model, choices: [{ index: 0, delta: { reasoning_content: r }, finish_reason: null }] })}\n\n`);
  chunks.push(`data: ${JSON.stringify({ id: chatId, object: "chat.completion.chunk", created, model, choices: [{ index: 0, delta: { content: cachedEntry.text || "" }, finish_reason: null }] })}\n\n`);
  chunks.push(`data: ${JSON.stringify({ id: chatId, object: "chat.completion.chunk", created, model, choices: [{ index: 0, delta: {}, finish_reason: "stop" }] })}\n\ndata: [DONE]\n\n`);
  return new Response(new TextEncoder().encode(chunks.join("")), { status: 200, headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache, no-transform", "X-Gemini-Cache": "HIT" } });
}

function clampPromptText(text, maxChars) {
  const s = String(text || "");
  if (!maxChars || s.length <= maxChars) return s;
  const head = Math.floor(maxChars * 0.35), tail = maxChars - head - 30;
  return s.slice(0, head) + "\n...[trimmed]...\n" + s.slice(s.length - tail);
}

function prepareGeminiPromptData(chat, tools = [], maxPromptChars = 48000) {
  const sysParts = chat?.instructions ? [String(chat.instructions)] : [];
  const msgs = Array.isArray(chat?.messages) ? chat.messages : Array.isArray(chat?.input) ? chat.input : typeof chat?.input === "string" ? [{ role: "user", content: chat.input }] : [];
  const convParts = [];
  let lastRole = "", latestTurnBlock = "", userMsgCount = 0;

  for (const m of msgs) {
    if (!m) continue;
    if (m.role === "system" || m.role === "developer") { const t = extractPlainText(m.content); if (t) sysParts.push(t); continue; }
    if (m.role === "tool" || m.type === "function_call_output") {
      const out = typeof (m.content ?? m.output) === "string" ? (m.content ?? m.output) : JSON.stringify(m.content ?? m.output ?? "");
      const blk = `<tool_result>\n${out.slice(0, 16000)}\n</tool_result>`;
      convParts.push(blk); latestTurnBlock = blk; lastRole = "tool"; continue;
    }
    if (m.role === "assistant") {
      const t = extractPlainText(m.content);
      if (t) { convParts.push(`[Assistant]\n${t}`); lastRole = "assistant"; }
      continue;
    }
    const ut = extractPlainText(m.content);
    if (ut) { userMsgCount++; convParts.push(`[User]\n${ut}`); latestTurnBlock = ut; lastRole = "user"; }
  }

  const normalizedTools = (tools || []).map((t) => { const fn = t?.type === "function" && t.function ? t.function : t; return { name: fn?.name || "", description: String(fn?.description || "").slice(0, 300), parameters: fn?.parameters || fn?.input_schema || { type: "object", properties: {} } }; }).filter((t) => t.name);
  const sysJoined = sysParts.join("\n\n");
  let fullPrompt = "";
  if (!sysJoined && !normalizedTools.length && convParts.length === 1 && msgs.length === 1) {
    fullPrompt = latestTurnBlock || "Hello";
  } else {
    const blocks = [];
    if (sysJoined) blocks.push(`[System Instructions]\n${sysJoined}`);
    if (normalizedTools.length) blocks.push(`### TOOL PROTOCOL\nTools: ${JSON.stringify(normalizedTools)}\nOutput ONLY ${TOOL_OPEN_TAG}{"name":"TOOL","arguments":{}}${TOOL_CLOSE_TAG} when calling a tool.`);
    blocks.push(...convParts);
    fullPrompt = blocks.join("\n\n") || "Hello";
  }

  return {
    fullPrompt: clampPromptText(fullPrompt, maxPromptChars),
    latestUserPrompt: clampPromptText(latestTurnBlock || "Hello", maxPromptChars),
    sysJoined: clampPromptText(sysJoined, Math.floor(maxPromptChars * 0.6)),
    sysHash: fnv1aHash(sysJoined).toString(16),
    msgCount: convParts.length,
    isSingleTurnPureChat: normalizedTools.length === 0 && userMsgCount === 1 && convParts.length === 1
  };
}

function parseSingleToolCallPayload(raw) {
  let c = String(raw || "").trim().replace(/^```(?:json|xml)?\s*/i, "").replace(/\s*```$/i, "").trim();
  if (!c) return null;
  const parse = (s) => { try { const o = JSON.parse(s), n = o?.name || o?.function?.name || ""; if (!n) return null; const a = o.arguments ?? o.args ?? o.parameters ?? {}; return { name: String(n).trim(), arguments: typeof a === "string" ? a : JSON.stringify(a) }; } catch { return null; } };
  const d = parse(c); if (d) return d;
  const fb = c.indexOf("{"), lb = c.lastIndexOf("}");
  return fb >= 0 && lb > fb ? parse(c.slice(fb, lb + 1)) : null;
}

function extractToolCallsFromFullText(fullText) {
  const text = String(fullText || ""), toolCalls = [], vis = [], re = /<tool_call>([\s\S]*?)<\/tool_call>/gi;
  let last = 0, m;
  while ((m = re.exec(text)) !== null) {
    vis.push(text.slice(last, m.index));
    const p = parseSingleToolCallPayload(m[1]);
    if (p) toolCalls.push({ id: `call_gweb_${Date.now()}_${toolCalls.length}`, type: "function", function: { name: p.name, arguments: p.arguments } });
    else vis.push(m[0]);
    last = re.lastIndex;
  }
  vis.push(text.slice(last));
  return { content: vis.join("").trim(), toolCalls };
}

function getPartialTagSuffixLength(str, tag) {
  for (let len = Math.min(str.length, tag.length - 1); len >= 1; len--) if (str.endsWith(tag.slice(0, len))) return len;
  return 0;
}

function mergeCookieHeader(base, setCookies) {
  const map = new Map();
  for (const pair of String(base || "").split(";")) { const i = pair.indexOf("="); if (i > 0) map.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim()); }
  for (const sc of setCookies || []) { const p = String(sc).split(";")[0], i = p.indexOf("="); if (i > 0) { const v = p.slice(i + 1).trim(); if (v && v !== '""') map.set(p.slice(0, i).trim(), v); } }
  return Array.from(map.entries()).map(([k, v]) => `${k}=${v}`).join("; ");
}

function extractNestedStrings(node, out = []) {
  if (typeof node === "string") { if (node.trim()) out.push(node); return out; }
  if (Array.isArray(node)) for (const x of node) extractNestedStrings(x, out);
  return out;
}

function extractTextFromGeminiLine(rawLine) {
  const line = String(rawLine || "").trim();
  if (!line.startsWith("[")) return null;
  try {
    const outer = JSON.parse(line);
    if (!Array.isArray(outer)) return null;
    for (const item of outer) {
      if (Array.isArray(item) && item[0] === "wrb.fr" && typeof item[2] === "string") {
        const inner = JSON.parse(item[2]), cand = inner?.[4]?.[0];
        if (!cand) continue;
        const cid = typeof inner?.[1]?.[0] === "string" ? inner[1][0] : "";
        const rid = typeof inner?.[1]?.[1] === "string" ? inner[1][1] : "";
        const rcid = typeof cand?.[0] === "string" ? cand[0] : "";
        const text = typeof cand?.[1]?.[0] === "string" ? cand[1][0] : "";
        let reasoning = "";
        if (cand?.[37]) reasoning = typeof cand[37]?.[0]?.[0] === "string" ? cand[37][0][0] : extractNestedStrings(cand[37]).join("\n\n");
        if (text || reasoning) return { text, reasoning, meta: cid ? { cid, rid, rcid } : null };
      }
    }
  } catch {}
  return null;
}

function parseGeminiWebFullBody(rawText) {
  let finalText = "", finalReasoning = "", finalMeta = null;
  for (const line of String(rawText || "").split("\n")) {
    const ex = extractTextFromGeminiLine(line);
    if (!ex) continue;
    if (ex.meta?.cid) finalMeta = ex.meta;
    if (ex.text && ex.text.length >= finalText.length) finalText = ex.text;
    if (ex.reasoning && ex.reasoning.length >= finalReasoning.length) finalReasoning = ex.reasoning;
  }
  return (!finalText && !finalReasoning)
    ? { text: "", reasoning: "", meta: null, error: "Không trích xuất được nội dung từ Gemini Web (cookie hết hạn hoặc bị chặn)" }
    : { text: finalText, reasoning: finalReasoning, meta: finalMeta, error: "" };
}

// ============================================================================
// UTILITY HELPERS
// ============================================================================
function extractResponsesUsage(r) { const u = r?.usage || {}; return { inputTokens: u.input_tokens || 0, outputTokens: u.output_tokens || 0, cachedTokens: u.input_tokens_details?.cached_tokens || 0 }; }
function extractChatUsage(c) { const u = c?.usage || {}; return { inputTokens: u.prompt_tokens || 0, outputTokens: u.completion_tokens || 0, cachedTokens: u.prompt_tokens_details?.cached_tokens || 0 }; }
function extractAnthropicUsage(a) { const u = a?.usage || {}; return { inputTokens: u.input_tokens || 0, outputTokens: u.output_tokens || 0, cachedTokens: (u.cache_read_input_tokens || 0) + (u.cache_creation_input_tokens || 0) }; }
function extractAnyUsage(o) {
  if (!o || typeof o !== "object") return null;
  if (o.response?.usage) return extractResponsesUsage(o.response);
  const u = o.usage || o.message?.usage;
  return u ? { inputTokens: u.input_tokens ?? u.prompt_tokens ?? 0, outputTokens: u.output_tokens ?? u.completion_tokens ?? 0, cachedTokens: u.cache_read_input_tokens ?? u.input_tokens_details?.cached_tokens ?? u.prompt_tokens_details?.cached_tokens ?? 0 } : null;
}
async function readWithTimeout(reader, ms) {
  let t; const p = new Promise((_, rej) => { t = setTimeout(() => rej(new Error(`Stream idle timeout (${ms}ms)`)), ms); });
  try { return await Promise.race([reader.read(), p]); } finally { clearTimeout(t); }
}
async function fetchWithTimeout(url, opts, ms) {
  const c = new AbortController(), t = setTimeout(() => c.abort(new Error("Request timeout")), ms);
  try { return await fetch(url, { ...opts, signal: c.signal }); } finally { clearTimeout(t); }
}
function normalizeSubPath(p) { p = p || "/"; if (p.startsWith("/api/")) p = p.slice(4); if (p.startsWith("/v1/")) p = p.slice(3); if (p.startsWith("/")) p = p.slice(1); return p.replace(/\/+$/, ""); }
function parseUpstreamConfig(s) {
  if (!s) return { error: "Chưa cấu hình UPSTREAM_CONFIG!" };
  try { const p = JSON.parse(String(s).replace(/[\u201C\u201D]/g, '"').trim()); return Array.isArray(p) && p.length ? { data: p } : { error: "UPSTREAM_CONFIG phải là mảng JSON không rỗng!" }; } catch { return { error: "Lỗi cú pháp JSON UPSTREAM_CONFIG!" }; }
}
function fallbackStaticModels(u, total) { return Array.isArray(u.models) ? u.models.map((id) => ({ id: total > 1 ? `${id} (${u.name})` : id, object: "model", owned_by: u.name })) : []; }
function buildCleanHeaders(inc, apiKey, hasBody = true, u = null) {
  const h = new Headers();
  const skip = new Set([
    "host",
    "authorization",
    "x-api-key",
    "anthropic-api-key",
    "cf-connecting-ip",
    "cf-ipcountry",
    "cf-ray",
    "cf-visitor",
    "cf-ew-via",
    "cdn-loop",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-real-ip",
    "content-length",
    "accept-encoding",
    "connection",
    "originator"
  ]);

  for (const [k, v] of inc.entries()) {
    if (!skip.has(k.toLowerCase())) h.set(k, v);
  }

  // Luôn xóa sạch mọi key header cũ để tránh xung đột với upstream
  h.delete("x-api-key");
  h.delete("anthropic-api-key");
  h.delete("authorization");

  const apiT = resolveApiType(u);
  const cleanKey = String(apiKey || "").trim();

  if (apiT === "claude-oauth") {
    if (cleanKey.startsWith("sk-ant-api")) {
      h.set("x-api-key", cleanKey);
    } else {
      h.set("Authorization", `Bearer ${cleanKey}`);
    }
    h.set("anthropic-version", "2023-06-01");
    h.set("anthropic-beta", CONFIG.CLAUDE_OAUTH_BETA);
    h.set("anthropic-dangerous-direct-browser-access", "true");
    h.set("User-Agent", "claude-cli/2.1.2 (external, cli)");
    h.set("x-app", "cli");
  } else if (apiT === "anthropic") {
    if (!ALLOWED_CLIENT_UA_REGEX.test(h.get("User-Agent") || "")) {
      h.set("User-Agent", CONFIG.DEFAULT_CODEX_UA);
    }
    if (cleanKey.startsWith("sk-ant-oat") || cleanKey.startsWith("sk-ant-ort")) {
      h.set("Authorization", `Bearer ${cleanKey}`);
      h.set("anthropic-beta", CONFIG.CLAUDE_OAUTH_BETA);
    } else {
      h.set("x-api-key", cleanKey);
    }
    if (!h.has("anthropic-version")) h.set("anthropic-version", "2023-06-01");
  } else {
    if (!ALLOWED_CLIENT_UA_REGEX.test(h.get("User-Agent") || "")) {
      h.set("User-Agent", CONFIG.DEFAULT_CODEX_UA);
      if (!h.has("originator")) h.set("originator", CONFIG.DEFAULT_ORIGINATOR);
    }
    h.set("Authorization", `Bearer ${cleanKey}`);
  }

  if (u?.headers && typeof u.headers === "object") {
    for (const [k, v] of Object.entries(u.headers)) {
      if (v === null || v === undefined) h.delete(k);
      else h.set(k, String(v));
    }
  }

  h.set("Accept-Encoding", "identity");
  if (hasBody && !h.has("Content-Type")) h.set("Content-Type", "application/json");
  return h;
}
function passthroughResponse(res, isSSE, extra = {}) {
  const h = new Headers(res.headers); applyCors(h);
  for (const [k, v] of Object.entries(extra)) h.set(k, v);
  if (isSSE) { h.set("Cache-Control", "no-cache, no-transform"); h.set("Connection", "keep-alive"); }
  return new Response(res.body, { status: res.status, headers: h });
}
function applyCors(h) { for (const [k, v] of Object.entries(CORS_HEADERS)) h.set(k, v); }
function jsonResponse(o, status = 200, extra = {}) { return new Response(JSON.stringify(o), { status, headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS, ...extra } }); }
function extractClientApiKey(req) {
  const a = req.headers.get("authorization") || "";
  if (/^bearer\s+/i.test(a)) return a.replace(/^bearer\s+/i, "").trim();
  return (req.headers.get("x-api-key") || req.headers.get("anthropic-api-key") || "").trim();
}
function extractPlainText(c) {
  if (c === null || c === undefined) return "";
  if (typeof c === "string") return c;
  if (Array.isArray(c)) return c.map((x) => typeof x === "string" ? x : (x?.text ?? (typeof x?.content === "string" ? x.content : ""))).filter(Boolean).join("\n");
  return String(c);
}
function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }
