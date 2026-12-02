// ============================================================================
// Cloudflare Worker AI Gateway v3.4.0 (Gemini Web Anti-Ban & Production Chat)
// - Full Protocol Translation: OpenAI Responses <-> Chat Completions <-> Anthropic Messages
// - Built-in Gemini Web Adapter (apiType: "gemini-web") running inside Durable Object:
//   + Anti-Ban Guard: Concurrency=1 per cookie, Human Pacing + Jitter, Soft RPM & Daily RPD Caps,
//     Fast-Failover on Soft-Throttle, No-Hammering Cooldowns, Persistent Cookie Rotation
//   + Smart Conversation Reuse ([cid, rid, rcid]) with Dynamic RAG/System Change Detection
//   + Short-TTL FAQ Answer Cache + Hot-Swap Runtime Cookies on /admin
//   + Optional Tool Calling Emulation (disabled cleanly when disableToolEmulation: true)
// - Smart Key Health, Circuit Breaker & EWMA TTFB (Global via Durable Object)
// - First-Chunk SSE Peek, Sticky Routing, Cross-Upstream Failover & Model Aliasing
// - Virtual Keys with RPM Limiting + Built-in /admin Dashboard + Live Models Explorer
// ============================================================================

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
  "Access-Control-Allow-Headers": "*",
  "Access-Control-Expose-Headers": "*"
};

const CONFIG = {
  VERSION: "3.4.0",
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
  DEFAULT_ORIGINATOR: "codex_cli_rs"
};

const GEMINI_DEFAULT_ANTIBAN = {
  minIntervalMs: 3500,                // Giãn cách tối thiểu 3.5s giữa 2 lượt cùng 1 cookie
  jitterMs: 1500,                     // Trễ ngẫu nhiên 0 - 1.5s giống nhịp người dùng
  maxWaitMs: 6000,                    // Nếu cần đợi quá 6s -> nhảy ngay cookie/fallback khác
  maxRpmPerCookie: 6,                 // Trần 6 request / phút / tài khoản Google
  maxRpdPerCookie: 120,               // Trần 120 request / ngày / tài khoản Google
  sessionTtlMs: 45 * 60 * 1000,       // Cache SNlM0e 45 phút (ít gọi GET /app)
  reuseConversation: true,            // Nối tiếp [cid, rid, rcid] theo phiên khách
  threadTtlMs: 30 * 60 * 1000,        // Giữ thread 30 phút
  cacheTtlMs: 5 * 60 * 1000,          // Cache 5 phút cho câu hỏi đơn lặp lại
  maxPromptChars: 36000,              // Giới hạn kích thước prompt
  stripReasoning: true,               // Ẩn khối suy nghĩ nội bộ khi trả lời khách
  cooldownOn429Ms: 15 * 60 * 1000,    // Nghỉ 15 phút nếu Google trả 429 hoặc rỗng
  cooldownOnAuthErrMs: 60 * 60 * 1000 // Nghỉ 60 phút nếu lỗi 401/403/SNlM0e
};

const GEMINI_WEB_DEFAULT_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36";
const ALLOWED_CLIENT_UA_REGEX = /(codex|claude|cursor|kilo|cline|roo|opencode|trae|copilot|grok|qoder|hermes|zcode)/i;
const REASONING_MODEL_REGEX = /(^|\/)(o1|o3|o4|gpt-5|codex|deepseek-reasoner|deepseek-r1|qwq)/i;
const SANITIZE_400_REGEX = /(unsupported parameter|unknown parameter|not supported with this model|does not support|invalid_request_error|temperature|top_p|reasoning|max_tokens|max_completion_tokens|stream_options)/i;

// Local isolate mirror
let modelsCache = { expiresAt: 0, payload: null };
const localState = {
  syncedAt: 0,
  keyHealth: {},
  geminiDaily: { date: "", counts: {} },
  runtimeCookiesMeta: [],
  runtimeCookieOnly: false,
  stats: { requests: 0, success: 0, errors: 0, failovers: 0, inputTokens: 0, outputTokens: 0, cachedTokens: 0 },
  virtualKeys: {},
  logs: []
};

// ============================================================================
// MAIN WORKER FETCH HANDLER
// ============================================================================
export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const rawPath = url.pathname.replace(/\/+$/, "") || "/";

    // 1. Admin Dashboard & Admin API
    if (rawPath === "/admin" || rawPath.startsWith("/admin/")) {
      return handleAdminRoute(request, env, url, rawPath);
    }

    const subPath = normalizeSubPath(url.pathname);
    const configResult = parseUpstreamConfig(env.UPSTREAM_CONFIG);
    if (configResult.error) {
      return jsonResponse({ error: { message: configResult.error, type: "config_error" } }, 500);
    }
    const upstreamConfig = configResult.data;
    const modelAliases = parseModelAliases(env.MODEL_ALIASES);

    // 2. Health endpoint
    if (subPath === "" || subPath === "v1" || subPath === "health") {
      return jsonResponse({
        status: "online",
        version: CONFIG.VERSION,
        colo: request.cf?.colo || "unknown",
        country: request.cf?.country || "unknown",
        auth_protected: Boolean(env.WORKER_AUTH_KEY),
        durable_object: Boolean(env.GATEWAY_STATE),
        kv_cache: Boolean(env.GATEWAY_KV),
        aliases_count: Object.keys(modelAliases).length,
        upstreams: upstreamConfig.map((u) => ({
          name: u.name,
          apiType: resolveApiType(u),
          priority: u.priority ?? 100,
          keys_count: Array.isArray(u.keys) ? u.keys.length : 0,
          fallbacks: u.fallbackUpstreams || [],
          ...(resolveApiType(u) === "gemini-web" ? { antiBan: resolveGeminiAntiBan(u) } : {})
        })),
        endpoints: ["/v1/responses", "/v1/chat/completions", "/v1/messages", "/v1/models", "/admin"]
      });
    }

    await syncLocalStateFromDO(env, false);

    // 3. Authentication (Master Key hoặc Virtual Key + RPM limit)
    const clientKey = extractClientApiKey(request);
    const authResult = await authenticateRequest(clientKey, env);
    if (!authResult.ok) {
      return jsonResponse({
        error: { message: authResult.message, type: authResult.type }
      }, authResult.status);
    }

    // 4. Models list (Isolate + KV Cache + Aliases)
    if ((subPath === "models" || subPath.endsWith("/models")) && request.method === "GET") {
      return handleModelsRoute(request, env, ctx, url, upstreamConfig, modelAliases);
    }

    // 5. Parse incoming request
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
            if (upstreamMatch && upstreamMatch[1]) {
              detectedUpstreamName = upstreamMatch[1].trim();
            }
            realModelName = resolvedAlias.replace(/\s*\(.*?\)/g, "").trim();
            bodyJson.model = realModelName;
          }
        } catch {
          bodyJson = null;
        }
      }
    }

    // 6. Cross-Upstream Failover Chain & Sticky Hash
    const candidateUpstreams = buildCandidateUpstreams(upstreamConfig, detectedUpstreamName, realModelName);
    const stickyHash = computeStickyHash(bodyJson, authResult.keyLabel);
    const sessionKey = computeSessionKey(bodyJson, authResult.keyLabel, stickyHash);
    const clientStreamRequested = Boolean(bodyJson && bodyJson.stream);
    const includeUsage = Boolean(bodyJson?.stream_options?.include_usage);

    // 7. Execute Cross-Upstream + Key Failover + First-Chunk Peek + 400 Auto-Sanitize
    const reqStartTime = Date.now();
    const execResult = await executeAcrossUpstreams({
      candidateUpstreams,
      subPath,
      urlSearch: url.search,
      httpMethod,
      incomingHeaders: request.headers,
      rawBodyText,
      bodyJson,
      realModelName,
      isNativeResponsesRoute,
      isChatCompletionsRoute,
      isAnthropicRoute,
      clientStreamRequested,
      clientKey,
      env,
      ctx,
      stickyHash,
      sessionKey
    });

    if (!execResult.ok) {
      recordRequestLog(env, ctx, {
        ts: Date.now(),
        model: realModelName || requestedModel || "unknown",
        upstream: execResult.lastUpstream || candidateUpstreams[0]?.name || "unknown",
        keyMask: execResult.lastKeyMask || "-",
        status: execResult.lastErrorResponse?.status || 502,
        ttfbMs: Date.now() - reqStartTime,
        inputTokens: 0,
        outputTokens: 0,
        cachedTokens: 0,
        mode: execResult.lastResponseMode || "error",
        failovers: execResult.failoverCount,
        client: authResult.keyLabel,
        error: execResult.errorSummary || "Upstream failed"
      });

      if (execResult.lastErrorResponse) {
        const errHeaders = new Headers(execResult.lastErrorResponse.headers);
        applyCors(errHeaders);
        return new Response(execResult.lastErrorResponse.body, {
          status: execResult.lastErrorResponse.status,
          headers: errHeaders
        });
      }
      return jsonResponse({
        error: {
          message: `Tất cả upstream và API key đều thất bại cho model '${realModelName}'. Chi tiết: ${execResult.errorSummary || "Unknown error"}`,
          type: "upstream_error"
        }
      }, 502);
    }

    // 8. Transform / Stream Response
    const {
      response,
      peekedReader,
      upstreamAbortController,
      responseMode,
      activeUpstream,
      effectiveModel,
      keyId,
      keyMask,
      ttfbMs,
      failoverCount
    } = execResult;

    const resContentType = (response.headers.get("content-type") || "").toLowerCase();
    const isEventStream = resContentType.includes("text/event-stream");

    const onFinishUsage = (usage, finalError = null) => {
      const inputTokens = usage?.inputTokens || 0;
      const outputTokens = usage?.outputTokens || 0;
      const cachedTokens = usage?.cachedTokens || 0;
      recordRequestLog(env, ctx, {
        ts: Date.now(),
        model: effectiveModel || realModelName,
        upstream: activeUpstream.name,
        keyMask,
        status: finalError ? 502 : response.status,
        ttfbMs,
        inputTokens,
        outputTokens,
        cachedTokens,
        mode: responseMode,
        failovers: failoverCount,
        client: authResult.keyLabel,
        error: finalError || ""
      });
      if (finalError) {
        reportKeyOutcome(env, ctx, {
          keyId,
          upstream: activeUpstream.name,
          keyMask,
          ok: false,
          status: 502,
          error: finalError
        });
      }
    };

    const extraDebugHeaders = {
      "X-Gateway-Upstream": activeUpstream.name,
      "X-Gateway-TTFB": `${ttfbMs}ms`,
      "X-Gateway-Failovers": String(failoverCount)
    };
    const gCache = response.headers.get("x-gemini-cache");
    if (gCache) extraDebugHeaders["X-Gemini-Cache"] = gCache;

    if (responseMode === "responses_sse_to_json") {
      if (isEventStream) {
        const assembled = await collectResponsesFromSSE(peekedReader, effectiveModel, upstreamAbortController);
        onFinishUsage(extractResponsesUsage(assembled));
        return jsonResponse(assembled, 200, extraDebugHeaders);
      }
      const rawJson = await response.json();
      onFinishUsage(extractResponsesUsage(rawJson));
      return jsonResponse(rawJson, response.status, extraDebugHeaders);
    }

    if (responseMode === "responses_to_chat") {
      if (clientStreamRequested && isEventStream) {
        return streamResponsesToChatCompletions({
          reader: peekedReader,
          abortController: upstreamAbortController,
          fallbackModel: effectiveModel,
          includeUsage,
          extraHeaders: extraDebugHeaders,
          onFinishUsage
        });
      }
      const respObj = isEventStream
        ? await collectResponsesFromSSE(peekedReader, effectiveModel, upstreamAbortController)
        : await response.json();
      onFinishUsage(extractResponsesUsage(respObj));
      return jsonResponse(convertResponsesJsonToChatCompletion(respObj, effectiveModel), response.status, extraDebugHeaders);
    }

    if (responseMode === "responses_to_anthropic") {
      if (clientStreamRequested && isEventStream) {
        return streamResponsesToAnthropic({
          reader: peekedReader,
          abortController: upstreamAbortController,
          fallbackModel: effectiveModel,
          extraHeaders: extraDebugHeaders,
          onFinishUsage
        });
      }
      const respObj = isEventStream
        ? await collectResponsesFromSSE(peekedReader, effectiveModel, upstreamAbortController)
        : await response.json();
      onFinishUsage(extractResponsesUsage(respObj));
      return jsonResponse(convertResponsesJsonToAnthropic(respObj, effectiveModel), response.status, extraDebugHeaders);
    }

    if (responseMode === "chat_to_anthropic") {
      if (clientStreamRequested && isEventStream) {
        return streamChatCompletionsToAnthropic({
          reader: peekedReader,
          abortController: upstreamAbortController,
          fallbackModel: effectiveModel,
          extraHeaders: extraDebugHeaders,
          onFinishUsage
        });
      }
      const chatObj = await response.json();
      onFinishUsage(extractChatUsage(chatObj));
      return jsonResponse(convertChatJsonToAnthropic(chatObj, effectiveModel), response.status, extraDebugHeaders);
    }

    if (isEventStream) {
      return passthroughSSEStream({
        reader: peekedReader,
        abortController: upstreamAbortController,
        responseHeaders: response.headers,
        status: response.status,
        extraHeaders: extraDebugHeaders,
        onFinishUsage
      });
    }

    if (resContentType.includes("application/json")) {
      const clonedText = await response.clone().text().catch(() => "");
      if (clonedText) {
        try {
          const parsed = JSON.parse(clonedText);
          onFinishUsage(extractAnyUsage(parsed));
        } catch {
          onFinishUsage(null);
        }
      } else {
        onFinishUsage(null);
      }
    } else {
      onFinishUsage(null);
    }
    return passthroughResponse(response, false, extraDebugHeaders);
  }
};

// ============================================================================
// CORE EXECUTION ENGINE: CROSS-UPSTREAM + KEY FAILOVER + FIRST-CHUNK PEEK
// ============================================================================
async function executeAcrossUpstreams(params) {
  const {
    candidateUpstreams,
    subPath,
    urlSearch,
    httpMethod,
    incomingHeaders,
    rawBodyText,
    bodyJson,
    realModelName,
    isNativeResponsesRoute,
    isChatCompletionsRoute,
    isAnthropicRoute,
    clientStreamRequested,
    clientKey,
    env,
    ctx,
    stickyHash,
    sessionKey
  } = params;

  let lastErrorResponse = null;
  let lastUpstream = "";
  let lastKeyMask = "";
  let lastResponseMode = "passthrough";
  let errorSummary = "";
  let failoverCount = 0;

  for (let uIdx = 0; uIdx < candidateUpstreams.length; uIdx++) {
    const upstream = candidateUpstreams[uIdx];
    const apiType = resolveApiType(upstream);
    const isGeminiWeb = apiType === "gemini-web";
    const antiBan = isGeminiWeb ? resolveGeminiAntiBan(upstream) : null;
    lastUpstream = upstream.name;

    const orderedKeys = isGeminiWeb
      ? selectOrderedGeminiKeys(upstream, stickyHash)
      : selectOrderedKeys(upstream.name, resolveRawApiKeys(upstream, clientKey, env), stickyHash);

    const limitedKeys = orderedKeys.slice(0, CONFIG.MAX_RETRY_KEYS_PER_UPSTREAM);
    if (limitedKeys.length === 0) {
      errorSummary = `Upstream '${upstream.name}' không có API key/cookie`;
      continue;
    }

    const effectiveModel = mapModelForUpstream(upstream, realModelName);
    const routePlan = buildUpstreamRequestPlan({
      upstream,
      subPath,
      httpMethod,
      rawBodyText,
      bodyJson,
      effectiveModel,
      isNativeResponsesRoute,
      isChatCompletionsRoute,
      isAnthropicRoute,
      clientStreamRequested,
      strictSanitize: false
    });

    lastResponseMode = routePlan.responseMode;
    const baseUrlClean = String(upstream.baseUrl || "").replace(/\/+$/, "");
    const targetUrl = `${baseUrlClean}/${routePlan.targetSubPath}${urlSearch}`;
    let bodyBuffer = routePlan.outgoingBodyText ? new TextEncoder().encode(routePlan.outgoingBodyText) : null;
    let didSanitizeRetry = false;

    let transientCount = 0;
    // Anti-ban: gemini-web tuyệt đối chỉ thử tối đa 1 lần trên mỗi cookie (không chọc lặp lại)
    const maxAttempts = isGeminiWeb
      ? limitedKeys.length
      : Math.max(limitedKeys.length, CONFIG.TRANSIENT_RETRIES + 1);

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const keyEntry = limitedKeys[attempt % limitedKeys.length];
      lastKeyMask = keyEntry.keyMask;

      // Anti-ban: nếu cookie gemini-web đang trong cooldown thật thì bỏ qua ngay, sang cookie hoặc fallback
      if (isGeminiWeb && keyEntry.isCoolingDown) {
        errorSummary = `Cookie ${keyEntry.keyMask} đang cooldown`;
        continue;
      }

      const upstreamHeaders = buildCleanHeaders(incomingHeaders, keyEntry.apiKey, bodyBuffer !== null, upstream);
      const attemptStart = Date.now();
      const abortController = new AbortController();
      const connectTimer = setTimeout(() => abortController.abort(new Error("Connect timeout")), CONFIG.CONNECT_TIMEOUT_MS);

      try {
        let res;
        if (isGeminiWeb) {
          let payloadForGWeb = bodyJson || {};
          if (routePlan.outgoingBodyText) {
            try {
              payloadForGWeb = JSON.parse(routePlan.outgoingBodyText);
            } catch {
              payloadForGWeb = bodyJson || {};
            }
          }
          res = await callGeminiWebUpstream({
            env,
            upstream,
            keyEntry,
            model: effectiveModel,
            chatPayload: payloadForGWeb,
            sessionKey,
            signal: abortController.signal
          });
        } else {
          res = await fetch(targetUrl, {
            method: httpMethod,
            headers: upstreamHeaders,
            body: bodyBuffer,
            redirect: "follow",
            signal: abortController.signal
          });
        }

        clearTimeout(connectTimer);
        const ttfbMs = Date.now() - attemptStart;

        if (res.ok) {
          const ct = (res.headers.get("content-type") || "").toLowerCase();

          if (ct.includes("application/json")) {
            const jsonCheck = await inspectJson200ForSoftError(res);
            if (jsonCheck.isSoftError) {
              lastErrorResponse = res;
              errorSummary = jsonCheck.reason;
              failoverCount++;
              reportKeyOutcome(env, ctx, {
                keyId: keyEntry.keyId,
                upstream: upstream.name,
                keyMask: keyEntry.keyMask,
                ok: false,
                status: 403,
                cooldownMs: isGeminiWeb ? antiBan.cooldownOnAuthErrMs : CONFIG.COOLDOWN_AUTH_OR_QUOTA_MS,
                error: jsonCheck.reason
              });
              continue;
            }

            reportKeyOutcome(env, ctx, {
              keyId: keyEntry.keyId,
              upstream: upstream.name,
              keyMask: keyEntry.keyMask,
              ok: true,
              ttfbMs
            });
            return {
              ok: true,
              response: res,
              peekedReader: null,
              upstreamAbortController: abortController,
              responseMode: routePlan.responseMode,
              activeUpstream: upstream,
              effectiveModel,
              keyId: keyEntry.keyId,
              keyMask: keyEntry.keyMask,
              ttfbMs,
              failoverCount
            };
          }

          if (ct.includes("text/event-stream") && res.body) {
            const peekResult = await peekFirstSSEChunk(res.body, abortController, CONFIG.FIRST_CHUNK_TIMEOUT_MS);
            if (!peekResult.ok) {
              abortController.abort(new Error(peekResult.error));
              errorSummary = `SSE fake-200 error: ${peekResult.error}`;
              failoverCount++;
              const isQuotaOrAuth = /(quota|insufficient|credit|balance|unauthorized|invalid_api_key|billing|cookie|snlm0e)/i.test(peekResult.error);
              const isRateLimit = /(rate_limit|429|too many|overloaded)/i.test(peekResult.error);
              const cdMs = isGeminiWeb
                ? (isQuotaOrAuth ? antiBan.cooldownOnAuthErrMs : antiBan.cooldownOn429Ms)
                : (isQuotaOrAuth ? CONFIG.COOLDOWN_AUTH_OR_QUOTA_MS : isRateLimit ? CONFIG.COOLDOWN_RATE_LIMIT_DEFAULT_MS : CONFIG.COOLDOWN_TRANSIENT_BASE_MS);
              reportKeyOutcome(env, ctx, {
                keyId: keyEntry.keyId,
                upstream: upstream.name,
                keyMask: keyEntry.keyMask,
                ok: false,
                status: isQuotaOrAuth ? 403 : isRateLimit ? 429 : 502,
                cooldownMs: cdMs,
                error: peekResult.error
              });
              continue;
            }

            const totalTtfb = Date.now() - attemptStart;
            reportKeyOutcome(env, ctx, {
              keyId: keyEntry.keyId,
              upstream: upstream.name,
              keyMask: keyEntry.keyMask,
              ok: true,
              ttfbMs: totalTtfb
            });
            return {
              ok: true,
              response: res,
              peekedReader: peekResult.reader,
              upstreamAbortController: abortController,
              responseMode: routePlan.responseMode,
              activeUpstream: upstream,
              effectiveModel,
              keyId: keyEntry.keyId,
              keyMask: keyEntry.keyMask,
              ttfbMs: totalTtfb,
              failoverCount
            };
          }

          reportKeyOutcome(env, ctx, {
            keyId: keyEntry.keyId,
            upstream: upstream.name,
            keyMask: keyEntry.keyMask,
            ok: true,
            ttfbMs
          });
          return {
            ok: true,
            response: res,
            peekedReader: res.body ? res.body.getReader() : null,
            upstreamAbortController: abortController,
            responseMode: routePlan.responseMode,
            activeUpstream: upstream,
            effectiveModel,
            keyId: keyEntry.keyId,
            keyMask: keyEntry.keyMask,
            ttfbMs,
            failoverCount
          };
        }

        // Anti-Ban Soft Throttle (bận / chạm ngưỡng bảo vệ RPM hoặc RPD): KHÔNG phạt khóa cookie, nhảy ngay sang cookie/upstream dự phòng
        if (res.headers.get("x-gateway-soft-throttle") === "1") {
          lastErrorResponse = res;
          const reason = res.headers.get("x-gateway-throttle-reason") || "Anti-ban soft throttle";
          errorSummary = `${upstream.name} (${keyEntry.keyMask}): ${reason}`;
          failoverCount++;
          continue;
        }

        lastErrorResponse = res;
        const errBodySnippet = await res.clone().text().then((t) => t.slice(0, 350)).catch(() => "");
        errorSummary = `HTTP ${res.status} (${upstream.name}): ${errBodySnippet.slice(0, 120)}`;

        if (res.status === 400 && !didSanitizeRetry && bodyJson && !isGeminiWeb && SANITIZE_400_REGEX.test(errBodySnippet)) {
          didSanitizeRetry = true;
          const sanitizedPlan = buildUpstreamRequestPlan({
            upstream,
            subPath,
            httpMethod,
            rawBodyText,
            bodyJson,
            effectiveModel,
            isNativeResponsesRoute,
            isChatCompletionsRoute,
            isAnthropicRoute,
            clientStreamRequested,
            strictSanitize: true
          });
          bodyBuffer = sanitizedPlan.outgoingBodyText ? new TextEncoder().encode(sanitizedPlan.outgoingBodyText) : null;
          attempt--;
          continue;
        }

        if (res.status === 404) {
          failoverCount++;
          break;
        }

        if (res.status === 400 || res.status === 422) {
          if (isGeminiWeb) {
            failoverCount++;
            continue;
          }
          return { ok: false, lastErrorResponse, lastUpstream, lastKeyMask, lastResponseMode, errorSummary, failoverCount };
        }

        if (res.status === 401 || res.status === 403) {
          failoverCount++;
          reportKeyOutcome(env, ctx, {
            keyId: keyEntry.keyId,
            upstream: upstream.name,
            keyMask: keyEntry.keyMask,
            ok: false,
            status: res.status,
            cooldownMs: isGeminiWeb ? antiBan.cooldownOnAuthErrMs : CONFIG.COOLDOWN_AUTH_OR_QUOTA_MS,
            error: `HTTP ${res.status}`
          });
          if (attempt + 1 >= limitedKeys.length) break;
          continue;
        }

        if (res.status === 429) {
          failoverCount++;
          const retryAfterMs = isGeminiWeb
            ? antiBan.cooldownOn429Ms
            : (parseRetryAfterMs(res.headers.get("retry-after")) || CONFIG.COOLDOWN_RATE_LIMIT_DEFAULT_MS);
          reportKeyOutcome(env, ctx, {
            keyId: keyEntry.keyId,
            upstream: upstream.name,
            keyMask: keyEntry.keyMask,
            ok: false,
            status: 429,
            cooldownMs: retryAfterMs,
            error: `HTTP 429 (cooldown ${Math.round(retryAfterMs / 1000)}s)`
          });
          transientCount++;
          if (isGeminiWeb) continue;
          if (attempt + 1 >= limitedKeys.length) {
            if (uIdx + 1 < candidateUpstreams.length) break;
            if (transientCount > CONFIG.TRANSIENT_RETRIES) break;
            await sleep(Math.min(CONFIG.RETRY_BASE_DELAY_MS * Math.pow(2, transientCount), 3000));
          }
          continue;
        }

        if ([408, 500, 502, 503, 504, 520, 522, 524].includes(res.status)) {
          failoverCount++;
          transientCount++;
          reportKeyOutcome(env, ctx, {
            keyId: keyEntry.keyId,
            upstream: upstream.name,
            keyMask: keyEntry.keyMask,
            ok: false,
            status: res.status,
            cooldownMs: isGeminiWeb ? antiBan.cooldownOn429Ms : CONFIG.COOLDOWN_TRANSIENT_BASE_MS,
            error: `HTTP ${res.status}`
          });
          if (isGeminiWeb) continue;
          if (attempt + 1 >= limitedKeys.length) {
            if (uIdx + 1 < candidateUpstreams.length) break;
            if (transientCount > CONFIG.TRANSIENT_RETRIES) break;
            const delay = CONFIG.RETRY_BASE_DELAY_MS * Math.pow(2, transientCount - 1) + Math.floor(Math.random() * 200);
            await sleep(Math.min(delay, 3500));
          }
          continue;
        }

        break;
      } catch (err) {
        clearTimeout(connectTimer);
        failoverCount++;
        transientCount++;
        const msg = err?.message || String(err);
        errorSummary = `Network/Timeout (${upstream.name}): ${msg}`;
        reportKeyOutcome(env, ctx, {
          keyId: keyEntry.keyId,
          upstream: upstream.name,
          keyMask: keyEntry.keyMask,
          ok: false,
          status: 504,
          cooldownMs: isGeminiWeb ? antiBan.cooldownOn429Ms : CONFIG.COOLDOWN_TRANSIENT_BASE_MS,
          error: msg.slice(0, 80)
        });
        if (isGeminiWeb) continue;
        if (attempt + 1 >= limitedKeys.length) {
          if (uIdx + 1 < candidateUpstreams.length) break;
          if (transientCount > CONFIG.TRANSIENT_RETRIES) break;
          await sleep(Math.min(CONFIG.RETRY_BASE_DELAY_MS * transientCount, 2500));
        }
      }
    }
  }

  return { ok: false, lastErrorResponse, lastUpstream, lastKeyMask, lastResponseMode, errorSummary, failoverCount };
}

function resolveRawApiKeys(upstream, clientKey, env) {
  let rawKeys = Array.isArray(upstream.keys) ? upstream.keys.filter(Boolean) : [];
  if (rawKeys.length === 0 && clientKey && !env.WORKER_AUTH_KEY) {
    rawKeys = [clientKey];
  }
  return rawKeys;
}

function selectOrderedGeminiKeys(upstream, stickyHash) {
  const now = Date.now();
  const today = getUtcDateKey();
  const dailyCounts = localState.geminiDaily?.date === today ? (localState.geminiDaily.counts || {}) : {};
  const antiBan = resolveGeminiAntiBan(upstream);
  const entries = [];

  // 1. Runtime Hot-Swap Cookies quản lý trên /admin
  const activeRuntime = (localState.runtimeCookiesMeta || []).filter((c) => c && c.enabled);
  for (const rc of activeRuntime) {
    const h = localState.keyHealth[rc.keyId] || {};
    const cooldownUntil = h.cooldownUntil || 0;
    entries.push({
      apiKey: "",
      runtimeCookieId: rc.id,
      keyId: rc.keyId,
      keyMask: rc.label ? `${rc.label} (${rc.keyMask})` : rc.keyMask,
      isCoolingDown: cooldownUntil > now,
      cooldownUntil,
      dailyUsed: dailyCounts[rc.keyId] || 0,
      ewmaTtfb: h.ewmaTtfbMs || 1500
    });
  }

  // 2. Cookies trong UPSTREAM_CONFIG Secret (bỏ qua nếu bật runtimeCookieOnly và đang có runtime cookie)
  if (!(localState.runtimeCookieOnly && activeRuntime.length > 0)) {
    const envKeys = Array.isArray(upstream.keys) ? upstream.keys.filter(Boolean) : [];
    for (const rawCookie of envKeys) {
      const keyId = makeKeyId(upstream.name, rawCookie);
      const h = localState.keyHealth[keyId] || {};
      const cooldownUntil = h.cooldownUntil || 0;
      entries.push({
        apiKey: rawCookie,
        runtimeCookieId: "",
        keyId,
        keyMask: maskApiKey(rawCookie),
        isCoolingDown: cooldownUntil > now,
        cooldownUntil,
        dailyUsed: dailyCounts[keyId] || 0,
        ewmaTtfb: h.ewmaTtfbMs || 1500
      });
    }
  }

  // Ưu tiên cookie chưa cooldown và chưa chạm trần RPD, giữ sticky cho phiên khách nhưng cân bằng tải ngày
  const available = entries.filter((e) => !e.isCoolingDown && e.dailyUsed < antiBan.maxRpdPerCookie);
  const exhaustedOrCooling = entries.filter((e) => e.isCoolingDown || e.dailyUsed >= antiBan.maxRpdPerCookie);

  if (available.length > 1) {
    const stickyIdx = stickyHash % available.length;
    const pinned = available[stickyIdx];
    const rest = available.filter((_, i) => i !== stickyIdx).sort((a, b) => a.dailyUsed - b.dailyUsed);
    return [pinned, ...rest, ...exhaustedOrCooling];
  }
  return [...available, ...exhaustedOrCooling];
}

// ============================================================================
// FIRST-CHUNK SSE PEEK & SYNTHETIC STREAM WRAPPER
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
      if (remaining <= 0) {
        await reader.cancel().catch(() => {});
        return { ok: false, error: "First-chunk SSE timeout" };
      }

      const { done, value } = await readWithTimeout(reader, remaining);
      if (done) {
        if (bufferedChunks.length === 0) {
          return { ok: false, error: "Empty SSE stream" };
        }
        return { ok: true, reader: createPrependedReader(bufferedChunks, reader) };
      }

      bufferedChunks.push(value);
      textBuffer += decoder.decode(value, { stream: true });

      const lines = textBuffer.split("\n");
      for (let i = 0; i < lines.length - 1; i++) {
        const line = lines[i].trim();
        if (!line || line.startsWith(":") || line.startsWith("event:")) continue;
        if (line.startsWith("data:")) {
          const dataStr = line.slice(5).trim();
          if (!dataStr || dataStr === "[DONE]") {
            return { ok: true, reader: createPrependedReader(bufferedChunks, reader) };
          }
          try {
            const evt = JSON.parse(dataStr);
            const sseErr = detectSSEErrorPayload(evt);
            if (sseErr) {
              await reader.cancel().catch(() => {});
              return { ok: false, error: sseErr };
            }
          } catch {
            // ignore
          }
          return { ok: true, reader: createPrependedReader(bufferedChunks, reader) };
        }
        if (line.startsWith("{")) {
          try {
            const obj = JSON.parse(line);
            const sseErr = detectSSEErrorPayload(obj);
            if (sseErr) {
              await reader.cancel().catch(() => {});
              return { ok: false, error: sseErr };
            }
          } catch {
            // ignore
          }
        }
      }

      if (textBuffer.length > 65536) {
        return { ok: true, reader: createPrependedReader(bufferedChunks, reader) };
      }
    }
  } catch (err) {
    await reader.cancel().catch(() => {});
    return { ok: false, error: err?.message || "SSE peek read error" };
  }
}

function detectSSEErrorPayload(evt) {
  if (!evt || typeof evt !== "object") return null;
  if (evt.type === "error") return evt.error?.message || evt.message || "Upstream SSE error event";
  if (evt.type === "response.failed") return evt.response?.error?.message || "Upstream response.failed";
  if (evt.error) return typeof evt.error === "string" ? evt.error : (evt.error.message || evt.error.code || "Upstream JSON error in SSE");
  if (evt.availableTokens !== undefined && evt.availableTokens < CONFIG.MIN_AVAILABLE_TOKENS) {
    return `availableTokens too low (${evt.availableTokens})`;
  }
  return null;
}

function createPrependedReader(initialChunks, underlyingReader) {
  let idx = 0;
  return {
    async read() {
      if (idx < initialChunks.length) return { done: false, value: initialChunks[idx++] };
      return underlyingReader.read();
    },
    async cancel(reason) {
      idx = initialChunks.length;
      return underlyingReader.cancel(reason);
    }
  };
}

async function inspectJson200ForSoftError(res) {
  try {
    const clonedText = await res.clone().text();
    if (!clonedText.startsWith("{")) return { isSoftError: false };
    const data = JSON.parse(clonedText);
    if (data.availableTokens !== undefined && data.availableTokens < CONFIG.MIN_AVAILABLE_TOKENS) {
      return { isSoftError: true, reason: `availableTokens=${data.availableTokens}` };
    }
    const errCode = typeof data.error === "string" ? data.error : data.error?.code;
    const errMsg = typeof data.error === "string" ? data.error : data.error?.message;
    if (errCode === "insufficient_quota" || errCode === "QUOTA_EXCEEDED" || /insufficient_quota|quota_exceeded/i.test(String(errMsg || ""))) {
      return { isSoftError: true, reason: errCode || errMsg || "insufficient_quota" };
    }
  } catch {
    // ignore
  }
  return { isSoftError: false };
}

// ============================================================================
// REQUEST ROUTING, MODEL ALIASING & PROTOCOL CONVERSION PLANNER
// ============================================================================
function buildUpstreamRequestPlan({
  upstream,
  subPath,
  httpMethod,
  rawBodyText,
  bodyJson,
  effectiveModel,
  isNativeResponsesRoute,
  isChatCompletionsRoute,
  isAnthropicRoute,
  clientStreamRequested,
  strictSanitize
}) {
  const apiType = resolveApiType(upstream);
  const isResponsesOnly = apiType === "responses";
  const isAnthropicNative = apiType === "anthropic";
  const isGeminiWeb = apiType === "gemini-web";
  const useResponsesUpstream = !isGeminiWeb && (isNativeResponsesRoute || isResponsesOnly);
  const shouldStripSampling = Boolean(strictSanitize || upstream.stripSamplingParams || isResponsesOnly || REASONING_MODEL_REGEX.test(effectiveModel));

  let targetSubPath = subPath;
  let responseMode = "passthrough";
  let outgoingPayloadObj = null;
  let outgoingBodyText = rawBodyText;

  if (bodyJson && httpMethod === "POST") {
    const clonedBody = { ...bodyJson, model: effectiveModel };

    if (isGeminiWeb) {
      targetSubPath = "chat/completions";
      if (isAnthropicRoute) {
        responseMode = "chat_to_anthropic";
        outgoingPayloadObj = convertAnthropicToOpenAIPayload(clonedBody, clientStreamRequested, false, false);
      } else {
        responseMode = "passthrough";
        outgoingPayloadObj = clonedBody;
      }
    } else if (isAnthropicRoute && isAnthropicNative) {
      targetSubPath = "messages";
      responseMode = "passthrough";
      outgoingPayloadObj = clonedBody;
    } else if (isNativeResponsesRoute) {
      targetSubPath = "responses";
      outgoingPayloadObj = normalizeNativeResponsesPayload(clonedBody, isResponsesOnly, shouldStripSampling, strictSanitize);
      if (isResponsesOnly && CONFIG.FORCE_STREAM_ON_RESPONSES_ONLY && !clientStreamRequested) {
        outgoingPayloadObj.stream = true;
        responseMode = "responses_sse_to_json";
      }
    } else if (isChatCompletionsRoute && useResponsesUpstream) {
      targetSubPath = "responses";
      responseMode = "responses_to_chat";
      outgoingPayloadObj = convertChatToResponsesPayload(clonedBody, isResponsesOnly, shouldStripSampling, strictSanitize);
      if (isResponsesOnly && CONFIG.FORCE_STREAM_ON_RESPONSES_ONLY && !clientStreamRequested) {
        outgoingPayloadObj.stream = true;
      }
    } else if (isAnthropicRoute && useResponsesUpstream) {
      targetSubPath = "responses";
      responseMode = "responses_to_anthropic";
      const shouldStreamUpstream = clientStreamRequested || (isResponsesOnly && CONFIG.FORCE_STREAM_ON_RESPONSES_ONLY);
      outgoingPayloadObj = convertAnthropicToResponsesPayload(clonedBody, shouldStreamUpstream, isResponsesOnly, shouldStripSampling, strictSanitize);
    } else if (isAnthropicRoute) {
      targetSubPath = "chat/completions";
      responseMode = "chat_to_anthropic";
      outgoingPayloadObj = convertAnthropicToOpenAIPayload(clonedBody, clientStreamRequested, shouldStripSampling, strictSanitize);
    } else {
      targetSubPath = subPath;
      outgoingPayloadObj = sanitizeGenericChatPayload(clonedBody, shouldStripSampling, strictSanitize);
    }

    if (outgoingPayloadObj) {
      outgoingBodyText = JSON.stringify(outgoingPayloadObj);
    }
  }

  return { targetSubPath, responseMode, outgoingBodyText };
}

function buildCandidateUpstreams(upstreamConfig, detectedName, realModelName) {
  const ordered = [];
  const added = new Set();
  const pushUnique = (u) => {
    if (u && !added.has(u.name)) {
      added.add(u.name);
      ordered.push(u);
    }
  };

  let primary = null;
  if (detectedName) {
    primary = upstreamConfig.find((u) => String(u.name || "").toLowerCase() === detectedName.toLowerCase());
  }
  if (!primary && realModelName) {
    const matches = upstreamConfig
      .filter((u) => upstreamSupportsModel(u, realModelName))
      .sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100));
    primary = matches[0] || null;
  }
  if (!primary) {
    primary = [...upstreamConfig].sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100))[0];
  }

  pushUnique(primary);

  if (Array.isArray(primary?.fallbackUpstreams)) {
    for (const fbName of primary.fallbackUpstreams) {
      const found = upstreamConfig.find((u) => String(u.name || "").toLowerCase() === String(fbName).toLowerCase());
      pushUnique(found);
    }
  }

  if (realModelName) {
    const others = upstreamConfig
      .filter((u) => !added.has(u.name) && upstreamSupportsModel(u, realModelName))
      .sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100));
    for (const u of others) pushUnique(u);
  }

  return ordered;
}

function upstreamSupportsModel(u, modelName) {
  const lower = String(modelName || "").toLowerCase();
  if (!lower) return false;
  if (u.modelMap && typeof u.modelMap === "object") {
    for (const k of Object.keys(u.modelMap)) {
      if (k.toLowerCase() === lower) return true;
    }
  }
  if (Array.isArray(u.models)) {
    return u.models.some((m) => String(m).toLowerCase() === lower);
  }
  return false;
}

function mapModelForUpstream(upstream, modelName) {
  if (!modelName || !upstream?.modelMap || typeof upstream.modelMap !== "object") return modelName;
  if (upstream.modelMap[modelName]) return upstream.modelMap[modelName];
  const lower = modelName.toLowerCase();
  for (const [k, v] of Object.entries(upstream.modelMap)) {
    if (k.toLowerCase() === lower) return v;
  }
  return modelName;
}

function resolveApiType(upstream) {
  if (!upstream) return "chat";
  if (upstream.apiType) return String(upstream.apiType).toLowerCase();
  if (CONFIG.RESPONSES_ONLY_UPSTREAMS.includes(String(upstream.name || "").toLowerCase())) {
    return "responses";
  }
  return "chat";
}

function resolveGeminiAntiBan(upstream) {
  const custom = upstream?.antiBan && typeof upstream.antiBan === "object" ? upstream.antiBan : {};
  return { ...GEMINI_DEFAULT_ANTIBAN, ...custom };
}

function parseModelAliases(envAliases) {
  if (!envAliases) return {};
  try {
    const parsed = JSON.parse(String(envAliases).replace(/[\u201C\u201D]/g, '"').trim());
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function resolveModelAlias(modelName, aliases) {
  if (!modelName || !aliases) return modelName;
  if (aliases[modelName]) return String(aliases[modelName]);
  const lower = modelName.toLowerCase();
  for (const [k, v] of Object.entries(aliases)) {
    if (k.toLowerCase() === lower) return String(v);
  }
  return modelName;
}

// ============================================================================
// SMART KEY SELECTION (STICKY ROUTING + CIRCUIT BREAKER + EWMA TTFB)
// ============================================================================
function selectOrderedKeys(upstreamName, rawKeys, stickyHash) {
  const now = Date.now();
  const entries = rawKeys.map((apiKey) => {
    const keyId = makeKeyId(upstreamName, apiKey);
    const keyMask = maskApiKey(apiKey);
    const health = localState.keyHealth[keyId] || {};
    const cooldownUntil = health.cooldownUntil || 0;
    const isCoolingDown = cooldownUntil > now;
    const ewmaTtfb = health.ewmaTtfbMs || 1500;
    return { apiKey, keyId, keyMask, isCoolingDown, cooldownUntil, ewmaTtfb };
  });

  const healthy = entries.filter((e) => !e.isCoolingDown);
  const cooling = entries.filter((e) => e.isCoolingDown).sort((a, b) => a.cooldownUntil - b.cooldownUntil);

  if (healthy.length > 1) {
    const stickyIdx = stickyHash % healthy.length;
    const pinned = healthy[stickyIdx];
    const rest = healthy.filter((_, idx) => idx !== stickyIdx);
    rest.sort((a, b) => a.ewmaTtfb - b.ewmaTtfb);
    return [pinned, ...rest, ...cooling];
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
    if (m && (m.role === "system" || m.role === "developer" || m.role === "user")) {
      seed += "|" + extractPlainText(m.content).slice(0, 512);
    }
  }
  return fnv1aHash(seed || fallbackSeed || "default");
}

function computeSessionKey(bodyJson, clientLabel, stickyHash) {
  if (bodyJson?.user) return `u:${String(bodyJson.user).slice(0, 80)}`;
  if (bodyJson?.prompt_cache_key) return `p:${String(bodyJson.prompt_cache_key).slice(0, 80)}`;
  const msgs = Array.isArray(bodyJson?.messages) ? bodyJson.messages : [];
  const firstUser = msgs.find((m) => m && m.role === "user");
  if (firstUser) {
    const t = extractPlainText(firstUser.content).slice(0, 200);
    return `m:${fnv1aHash(`${clientLabel}|${bodyJson?.model || ""}|${t}`).toString(16)}`;
  }
  return `h:${stickyHash.toString(16)}`;
}

function fnv1aHash(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function makeKeyId(upstreamName, apiKey) {
  return `${upstreamName}:${fnv1aHash(`${upstreamName}|${apiKey}`).toString(16)}`;
}

function maskApiKey(key) {
  const s = String(key || "");
  if (s.length <= 10) return "***";
  return `${s.slice(0, 6)}...${s.slice(-4)}`;
}

function getUtcDateKey() {
  return new Date().toISOString().slice(0, 10);
}

function parseRetryAfterMs(headerVal) {
  if (!headerVal) return 0;
  const secs = Number(headerVal);
  if (!Number.isNaN(secs) && secs > 0) return Math.min(secs * 1000, 10 * 60 * 1000);
  const dateMs = Date.parse(headerVal);
  if (!Number.isNaN(dateMs) && dateMs > Date.now()) return Math.min(dateMs - Date.now(), 10 * 60 * 1000);
  return 0;
}

// ============================================================================
// PAYLOAD CONVERTERS & AUTO-SANITIZER
// ============================================================================
function mapThinkingBudgetToEffort(budget) {
  const n = Number(budget || 0);
  if (n >= 16000) return "high";
  if (n >= 4000) return "medium";
  return "low";
}

function stripUnsupportedParams(payload, shouldStripSampling, strictSanitize) {
  if (shouldStripSampling) {
    delete payload.temperature;
    delete payload.top_p;
    delete payload.presence_penalty;
    delete payload.frequency_penalty;
    delete payload.logprobs;
    delete payload.top_logprobs;
  }
  if (strictSanitize) {
    delete payload.temperature;
    delete payload.top_p;
    delete payload.presence_penalty;
    delete payload.frequency_penalty;
    delete payload.reasoning;
    delete payload.reasoning_effort;
    delete payload.stream_options;
    delete payload.parallel_tool_calls;
  }
  return payload;
}

function sanitizeGenericChatPayload(body, shouldStripSampling, strictSanitize) {
  const payload = { ...body };
  if (payload.thinking && !payload.reasoning_effort && !strictSanitize) {
    if (payload.thinking.type === "enabled") {
      payload.reasoning_effort = mapThinkingBudgetToEffort(payload.thinking.budget_tokens);
    }
    delete payload.thinking;
  }
  return stripUnsupportedParams(payload, shouldStripSampling, strictSanitize);
}

function normalizeNativeResponsesPayload(body, strictCodex, shouldStripSampling, strictSanitize) {
  const payload = { ...body };
  if (strictCodex) {
    if (payload.store === undefined) payload.store = false;
    if (!payload.instructions) payload.instructions = CONFIG.DEFAULT_INSTRUCTIONS;
    if (typeof payload.input === "string") {
      payload.input = [{ type: "message", role: "user", content: [{ type: "input_text", text: payload.input }] }];
    }
  }
  return stripUnsupportedParams(payload, shouldStripSampling, strictSanitize);
}

function convertChatToResponsesPayload(chat, strictCodex, shouldStripSampling, strictSanitize) {
  const instructionsParts = [];
  const input = [];

  for (const msg of chat.messages || []) {
    if (msg.role === "system" || msg.role === "developer") {
      const text = extractPlainText(msg.content);
      if (text) instructionsParts.push(text);
      continue;
    }
    if (msg.role === "tool") {
      input.push({
        type: "function_call_output",
        call_id: msg.tool_call_id || `call_${Math.random().toString(36).slice(2, 10)}`,
        output: typeof msg.content === "string" ? msg.content : JSON.stringify(msg.content ?? "")
      });
      continue;
    }
    if (msg.role === "assistant") {
      const text = extractPlainText(msg.content);
      if (text) input.push({ type: "message", role: "assistant", content: [{ type: "output_text", text }] });
      if (Array.isArray(msg.tool_calls)) {
        for (const tc of msg.tool_calls) {
          input.push({
            type: "function_call",
            call_id: tc.id || `call_${Math.random().toString(36).slice(2, 10)}`,
            name: tc.function?.name || tc.name || "",
            arguments: typeof tc.function?.arguments === "string" ? tc.function.arguments : JSON.stringify(tc.function?.arguments || {})
          });
        }
      }
      continue;
    }

    if (Array.isArray(msg.content)) {
      const parts = msg.content.map((part) => {
        if (part.type === "text") return { type: "input_text", text: part.text || "" };
        if (part.type === "image_url") {
          return { type: "input_image", image_url: typeof part.image_url === "string" ? part.image_url : part.image_url?.url };
        }
        return { type: "input_text", text: JSON.stringify(part) };
      });
      input.push({ type: "message", role: "user", content: parts });
    } else {
      input.push({ type: "message", role: "user", content: [{ type: "input_text", text: String(msg.content ?? "") }] });
    }
  }

  const payload = {
    model: chat.model,
    input: input.length > 0 ? input : [{ type: "message", role: "user", content: [{ type: "input_text", text: "" }] }],
    stream: Boolean(chat.stream)
  };

  if (strictCodex) {
    payload.store = false;
    payload.instructions = instructionsParts.length > 0 ? instructionsParts.join("\n\n") : CONFIG.DEFAULT_INSTRUCTIONS;
  } else if (instructionsParts.length > 0) {
    payload.instructions = instructionsParts.join("\n\n");
  }

  if (chat.temperature !== undefined) payload.temperature = chat.temperature;
  if (chat.top_p !== undefined) payload.top_p = chat.top_p;

  const maxOut = chat.max_completion_tokens ?? chat.max_tokens;
  if (maxOut !== undefined && maxOut !== null) payload.max_output_tokens = maxOut;

  if (Array.isArray(chat.tools) && chat.tools.length > 0) {
    payload.tools = chat.tools.map((t) => {
      if (t.type === "function" && t.function) {
        return { type: "function", name: t.function.name, description: t.function.description, parameters: t.function.parameters };
      }
      return t;
    });
  }

  if (chat.tool_choice !== undefined) {
    if (typeof chat.tool_choice === "object" && chat.tool_choice?.type === "function" && chat.tool_choice?.function?.name) {
      payload.tool_choice = { type: "function", name: chat.tool_choice.function.name };
    } else {
      payload.tool_choice = chat.tool_choice;
    }
  }

  if (chat.reasoning !== undefined) payload.reasoning = chat.reasoning;
  else if (chat.reasoning_effort !== undefined) payload.reasoning = { effort: chat.reasoning_effort, summary: "auto" };

  return stripUnsupportedParams(payload, shouldStripSampling, strictSanitize);
}

function convertAnthropicToResponsesPayload(anth, stream, strictCodex, shouldStripSampling, strictSanitize) {
  const input = [];

  for (const msg of anth.messages || []) {
    const role = msg.role === "assistant" ? "assistant" : "user";
    if (typeof msg.content === "string") {
      input.push({ type: "message", role, content: [{ type: role === "assistant" ? "output_text" : "input_text", text: msg.content }] });
      continue;
    }

    if (Array.isArray(msg.content)) {
      const contentParts = [];
      const flushParts = () => {
        if (contentParts.length > 0) {
          input.push({ type: "message", role, content: [...contentParts] });
          contentParts.length = 0;
        }
      };

      for (const block of msg.content) {
        if (block.type === "text" && block.text) {
          contentParts.push({ type: role === "assistant" ? "output_text" : "input_text", text: block.text });
        } else if (block.type === "image" && block.source) {
          const imgUrl = block.source.type === "base64"
            ? `data:${block.source.media_type || "image/png"};base64,${block.source.data}`
            : block.source.url;
          if (imgUrl) contentParts.push({ type: "input_image", image_url: imgUrl });
        } else if (block.type === "tool_use") {
          flushParts();
          input.push({
            type: "function_call",
            call_id: block.id || `call_${Math.random().toString(36).slice(2, 10)}`,
            name: block.name || "",
            arguments: typeof block.input === "string" ? block.input : JSON.stringify(block.input || {})
          });
        } else if (block.type === "tool_result") {
          flushParts();
          input.push({
            type: "function_call_output",
            call_id: block.tool_use_id || `call_${Math.random().toString(36).slice(2, 10)}`,
            output: extractPlainText(block.content)
          });
        }
      }
      flushParts();
    }
  }

  const payload = {
    model: anth.model,
    input: input.length > 0 ? input : [{ type: "message", role: "user", content: [{ type: "input_text", text: "" }] }],
    stream: Boolean(stream)
  };

  const sysText = extractPlainText(anth.system);
  if (strictCodex) {
    payload.store = false;
    payload.instructions = sysText || CONFIG.DEFAULT_INSTRUCTIONS;
  } else if (sysText) {
    payload.instructions = sysText;
  }

  if (anth.temperature !== undefined) payload.temperature = anth.temperature;
  if (anth.top_p !== undefined) payload.top_p = anth.top_p;
  if (anth.max_tokens !== undefined) payload.max_output_tokens = anth.max_tokens;
  if (anth.thinking?.type === "enabled") {
    payload.reasoning = { effort: mapThinkingBudgetToEffort(anth.thinking.budget_tokens), summary: "auto" };
  }

  if (Array.isArray(anth.tools) && anth.tools.length > 0) {
    payload.tools = anth.tools.map((t) => ({
      type: "function",
      name: t.name,
      description: t.description || "",
      parameters: t.input_schema || { type: "object", properties: {} }
    }));
  }

  if (anth.tool_choice) {
    if (anth.tool_choice.type === "auto") payload.tool_choice = "auto";
    else if (anth.tool_choice.type === "any") payload.tool_choice = "required";
    else if (anth.tool_choice.type === "none") payload.tool_choice = "none";
    else if (anth.tool_choice.type === "tool" && anth.tool_choice.name) {
      payload.tool_choice = { type: "function", name: anth.tool_choice.name };
    }
  }

  return stripUnsupportedParams(payload, shouldStripSampling, strictSanitize);
}

function convertAnthropicToOpenAIPayload(anth, stream, shouldStripSampling, strictSanitize) {
  const messages = [];
  const sysText = extractPlainText(anth.system);
  if (sysText) messages.push({ role: "system", content: sysText });

  for (const msg of anth.messages || []) {
    if (typeof msg.content === "string") {
      messages.push({ role: msg.role, content: msg.content });
      continue;
    }

    if (Array.isArray(msg.content)) {
      const contentParts = [];
      const toolCalls = [];
      const toolResults = [];
      let hasImage = false;

      for (const block of msg.content) {
        if (block.type === "text" && block.text) {
          contentParts.push({ type: "text", text: block.text });
        } else if (block.type === "image" && block.source) {
          hasImage = true;
          const imgUrl = block.source.type === "base64"
            ? `data:${block.source.media_type || "image/png"};base64,${block.source.data}`
            : block.source.url;
          if (imgUrl) contentParts.push({ type: "image_url", image_url: { url: imgUrl } });
        } else if (block.type === "tool_use") {
          toolCalls.push({
            id: block.id || `call_${Math.random().toString(36).slice(2, 10)}`,
            type: "function",
            function: { name: block.name || "", arguments: typeof block.input === "string" ? block.input : JSON.stringify(block.input || {}) }
          });
        } else if (block.type === "tool_result") {
          toolResults.push({ role: "tool", tool_call_id: block.tool_use_id || "", content: extractPlainText(block.content) });
        }
      }

      if (contentParts.length > 0 || toolCalls.length > 0) {
        const contentVal = contentParts.length === 0 ? null : hasImage ? contentParts : contentParts.map((p) => p.text).join("\n");
        const m = { role: msg.role, content: contentVal };
        if (toolCalls.length > 0) m.tool_calls = toolCalls;
        messages.push(m);
      }
      messages.push(...toolResults);
    }
  }

  const payload = { model: anth.model, messages, stream: Boolean(stream) };
  if (stream && !strictSanitize) payload.stream_options = { include_usage: true };
  if (anth.temperature !== undefined) payload.temperature = anth.temperature;
  if (anth.top_p !== undefined) payload.top_p = anth.top_p;
  if (anth.max_tokens !== undefined) payload.max_tokens = anth.max_tokens;
  if (Array.isArray(anth.stop_sequences) && anth.stop_sequences.length > 0) payload.stop = anth.stop_sequences;
  if (anth.thinking?.type === "enabled") payload.reasoning_effort = mapThinkingBudgetToEffort(anth.thinking.budget_tokens);

  if (Array.isArray(anth.tools) && anth.tools.length > 0) {
    payload.tools = anth.tools.map((t) => ({
      type: "function",
      function: { name: t.name, description: t.description || "", parameters: t.input_schema || { type: "object", properties: {} } }
    }));
  }

  if (anth.tool_choice) {
    if (anth.tool_choice.type === "auto") payload.tool_choice = "auto";
    else if (anth.tool_choice.type === "any") payload.tool_choice = "required";
    else if (anth.tool_choice.type === "none") payload.tool_choice = "none";
    else if (anth.tool_choice.type === "tool" && anth.tool_choice.name) {
      payload.tool_choice = { type: "function", function: { name: anth.tool_choice.name } };
    }
  }

  return stripUnsupportedParams(payload, shouldStripSampling, strictSanitize);
}

// ============================================================================
// STREAMING & JSON CONVERTERS (WITH CANCEL, IDLE TIMEOUT & HEARTBEAT)
// ============================================================================
function createManagedSSEResponse({ reader, abortController, headers, status = 200, processor }) {
  const encoder = new TextEncoder();
  let closed = false;
  let lastWriteAt = Date.now();
  let heartbeatTimer = null;

  const stream = new ReadableStream({
    async start(controller) {
      const safeEnqueue = (strOrBytes) => {
        if (closed) return;
        try {
          const bytes = typeof strOrBytes === "string" ? encoder.encode(strOrBytes) : strOrBytes;
          controller.enqueue(bytes);
          lastWriteAt = Date.now();
        } catch {
          closed = true;
        }
      };

      const safeClose = () => {
        if (closed) return;
        closed = true;
        if (heartbeatTimer) clearInterval(heartbeatTimer);
        try {
          controller.close();
        } catch {
          // ignore
        }
      };

      heartbeatTimer = setInterval(() => {
        if (closed) {
          clearInterval(heartbeatTimer);
          return;
        }
        if (Date.now() - lastWriteAt >= CONFIG.HEARTBEAT_INTERVAL_MS) {
          safeEnqueue(": keep-alive\n\n");
        }
      }, 5000);

      try {
        await processor({
          reader,
          safeEnqueue,
          isClosed: () => closed,
          readNext: () => readWithTimeout(reader, CONFIG.STREAM_IDLE_TIMEOUT_MS)
        });
      } catch (err) {
        if (!closed) console.error("[StreamProcessor Error]", err?.message || err);
      } finally {
        safeClose();
      }
    },
    async cancel() {
      closed = true;
      if (heartbeatTimer) clearInterval(heartbeatTimer);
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
  headers.set("Cache-Control", "no-cache, no-transform");
  headers.set("Connection", "keep-alive");

  return createManagedSSEResponse({
    reader,
    abortController,
    headers,
    status,
    processor: async ({ safeEnqueue, isClosed, readNext }) => {
      const decoder = new TextDecoder();
      let spyBuffer = "";
      let capturedUsage = null;
      let streamErr = null;

      try {
        while (!isClosed()) {
          const { done, value } = await readNext();
          if (done) break;
          safeEnqueue(value);

          spyBuffer += decoder.decode(value, { stream: true });
          const lines = spyBuffer.split("\n");
          spyBuffer = lines.pop() || "";
          for (const rawLine of lines) {
            const line = rawLine.trim();
            if (!line.startsWith("data:")) continue;
            const dataStr = line.slice(5).trim();
            if (!dataStr || dataStr === "[DONE]") continue;
            if (dataStr.includes('"usage"')) {
              try {
                const parsed = JSON.parse(dataStr);
                const u = extractAnyUsage(parsed);
                if (u && (u.inputTokens || u.outputTokens)) capturedUsage = u;
              } catch {}
            }
          }
        }
      } catch (err) {
        streamErr = err?.message || "Stream idle timeout";
      } finally {
        onFinishUsage(capturedUsage, streamErr);
      }
    }
  });
}

function streamResponsesToChatCompletions({ reader, abortController, fallbackModel, includeUsage, extraHeaders, onFinishUsage }) {
  const headers = new Headers({
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-cache, no-transform",
    "Connection": "keep-alive",
    ...extraHeaders
  });
  applyCors(headers);

  return createManagedSSEResponse({
    reader,
    abortController,
    headers,
    processor: async ({ safeEnqueue, isClosed, readNext }) => {
      const decoder = new TextDecoder();
      const chatId = `chatcmpl_${Date.now()}`;
      const created = Math.floor(Date.now() / 1000);
      let model = fallbackModel;
      let buffer = "";
      let hasToolCall = false;
      let sentFinish = false;
      let finalUsage = null;
      let ledgerUsage = null;
      let streamErr = null;
      const toolIndexByItemId = new Map();
      let nextToolIndex = 0;

      const sendChunk = (delta, finishReason = null, usage = null) => {
        const chunk = {
          id: chatId,
          object: "chat.completion.chunk",
          created,
          model,
          choices: delta !== null ? [{ index: 0, delta, finish_reason: finishReason }] : []
        };
        if (usage) chunk.usage = usage;
        safeEnqueue(`data: ${JSON.stringify(chunk)}\n\n`);
      };

      try {
        while (!isClosed()) {
          const { done, value } = await readNext();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split("\n");
          buffer = lines.pop() || "";

          for (const rawLine of lines) {
            const line = rawLine.trim();
            if (!line.startsWith("data:")) continue;
            const dataStr = line.slice(5).trim();
            if (!dataStr || dataStr === "[DONE]") continue;

            let evt;
            try { evt = JSON.parse(dataStr); } catch { continue; }
            if (evt.response?.model) model = evt.response.model;

            if (evt.type === "response.output_text.delta" && evt.delta) {
              sendChunk({ content: evt.delta });
            } else if ((evt.type === "response.reasoning_summary_text.delta" || evt.type === "response.reasoning_text.delta") && evt.delta) {
              sendChunk({ reasoning_content: evt.delta });
            } else if (evt.type === "response.output_item.added" && evt.item?.type === "function_call") {
              hasToolCall = true;
              const idx = nextToolIndex++;
              toolIndexByItemId.set(evt.item.id || evt.item.call_id, idx);
              sendChunk({
                tool_calls: [{
                  index: idx,
                  id: evt.item.call_id || evt.item.id || `call_${idx}`,
                  type: "function",
                  function: { name: evt.item.name || "", arguments: "" }
                }]
              });
            } else if (evt.type === "response.function_call_arguments.delta" && evt.delta) {
              const idx = toolIndexByItemId.get(evt.item_id) ?? 0;
              sendChunk({ tool_calls: [{ index: idx, function: { arguments: evt.delta } }] });
            } else if (evt.type === "response.completed" || evt.type === "response.incomplete") {
              if (evt.response?.usage) {
                ledgerUsage = extractResponsesUsage(evt.response);
                finalUsage = {
                  prompt_tokens: ledgerUsage.inputTokens,
                  completion_tokens: ledgerUsage.outputTokens,
                  total_tokens: ledgerUsage.inputTokens + ledgerUsage.outputTokens,
                  prompt_tokens_details: { cached_tokens: ledgerUsage.cachedTokens }
                };
              }
              sentFinish = true;
              sendChunk({}, evt.type === "response.incomplete" ? "length" : (hasToolCall ? "tool_calls" : "stop"));
            } else if (evt.type === "response.failed" || evt.type === "error") {
              const msg = evt.response?.error?.message || evt.error?.message || "Upstream response failed";
              streamErr = msg;
              sendChunk({ content: `\n[Error: ${msg}]` }, "stop");
              sentFinish = true;
            }
          }
        }

        if (!isClosed()) {
          if (!sentFinish) sendChunk({}, hasToolCall ? "tool_calls" : "stop");
          if (includeUsage && finalUsage) sendChunk(null, null, finalUsage);
          safeEnqueue("data: [DONE]\n\n");
        }
      } catch (err) {
        streamErr = err?.message || "Responses->Chat stream interrupted";
        if (!isClosed()) {
          sendChunk({ content: `\n[Gateway Stream Error: ${streamErr}]` }, "stop");
          safeEnqueue("data: [DONE]\n\n");
        }
      } finally {
        onFinishUsage(ledgerUsage, streamErr);
      }
    }
  });
}

function streamResponsesToAnthropic({ reader, abortController, fallbackModel, extraHeaders, onFinishUsage }) {
  const headers = new Headers({
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-cache, no-transform",
    "Connection": "keep-alive",
    ...extraHeaders
  });
  applyCors(headers);

  return createManagedSSEResponse({
    reader,
    abortController,
    headers,
    processor: async ({ safeEnqueue, isClosed, readNext }) => {
      const decoder = new TextDecoder();
      const msgId = `msg_${Date.now()}`;
      let buffer = "";
      let currentBlockIndex = -1;
      let currentBlockType = null;
      let activeToolItemId = null;
      let hasToolUse = false;
      let stopReason = "end_turn";
      let inputTokens = 0;
      let outputTokens = 0;
      let cachedTokens = 0;
      let streamErr = null;
      const pendingTools = new Map();

      const emit = (event, data) => safeEnqueue(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
      const closeCurrentBlock = () => {
        if (currentBlockIndex >= 0 && currentBlockType !== null) {
          emit("content_block_stop", { type: "content_block_stop", index: currentBlockIndex });
          currentBlockType = null;
          activeToolItemId = null;
        }
      };

      const flushPendingTools = () => {
        for (const [itemId, t] of pendingTools.entries()) {
          closeCurrentBlock();
          currentBlockIndex++;
          currentBlockType = "tool_use";
          activeToolItemId = itemId;
          emit("content_block_start", { type: "content_block_start", index: currentBlockIndex, content_block: { type: "tool_use", id: t.id, name: t.name, input: {} } });
          if (t.args) emit("content_block_delta", { type: "content_block_delta", index: currentBlockIndex, delta: { type: "input_json_delta", partial_json: t.args } });
          if (t.done) closeCurrentBlock();
          pendingTools.delete(itemId);
          if (!t.done) break;
        }
      };

      try {
        emit("message_start", {
          type: "message_start",
          message: { id: msgId, type: "message", role: "assistant", content: [], model: fallbackModel, stop_reason: null, stop_sequence: null, usage: { input_tokens: 0, output_tokens: 0 } }
        });

        while (!isClosed()) {
          const { done, value } = await readNext();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split("\n");
          buffer = lines.pop() || "";

          for (const rawLine of lines) {
            const line = rawLine.trim();
            if (!line.startsWith("data:")) continue;
            const dataStr = line.slice(5).trim();
            if (!dataStr || dataStr === "[DONE]") continue;

            let evt;
            try { evt = JSON.parse(dataStr); } catch { continue; }

            if ((evt.type === "response.reasoning_summary_text.delta" || evt.type === "response.reasoning_text.delta") && evt.delta) {
              if (currentBlockType !== "thinking") {
                closeCurrentBlock();
                currentBlockIndex++;
                currentBlockType = "thinking";
                emit("content_block_start", { type: "content_block_start", index: currentBlockIndex, content_block: { type: "thinking", thinking: "" } });
              }
              emit("content_block_delta", { type: "content_block_delta", index: currentBlockIndex, delta: { type: "thinking_delta", thinking: evt.delta } });
            } else if (evt.type === "response.output_text.delta" && evt.delta) {
              if (currentBlockType !== "text") {
                closeCurrentBlock();
                currentBlockIndex++;
                currentBlockType = "text";
                emit("content_block_start", { type: "content_block_start", index: currentBlockIndex, content_block: { type: "text", text: "" } });
              }
              emit("content_block_delta", { type: "content_block_delta", index: currentBlockIndex, delta: { type: "text_delta", text: evt.delta } });
            } else if (evt.type === "response.output_item.added" && evt.item?.type === "function_call") {
              hasToolUse = true;
              const itemId = evt.item.id || evt.item.call_id || `fc_${Date.now()}_${currentBlockIndex}`;
              const callId = evt.item.call_id || evt.item.id || `toolu_${Date.now()}`;
              const name = evt.item.name || "";
              if (currentBlockType === "tool_use" && activeToolItemId && activeToolItemId !== itemId) {
                pendingTools.set(itemId, { id: callId, name, args: "", done: false });
              } else {
                closeCurrentBlock();
                currentBlockIndex++;
                currentBlockType = "tool_use";
                activeToolItemId = itemId;
                emit("content_block_start", { type: "content_block_start", index: currentBlockIndex, content_block: { type: "tool_use", id: callId, name, input: {} } });
              }
            } else if (evt.type === "response.function_call_arguments.delta" && evt.delta) {
              const itemId = evt.item_id;
              if (currentBlockType === "tool_use" && (!itemId || itemId === activeToolItemId)) {
                emit("content_block_delta", { type: "content_block_delta", index: currentBlockIndex, delta: { type: "input_json_delta", partial_json: evt.delta } });
              } else if (itemId && pendingTools.has(itemId)) {
                pendingTools.get(itemId).args += evt.delta;
              }
            } else if (evt.type === "response.output_item.done" && evt.item?.type === "function_call") {
              const itemId = evt.item.id || evt.item.call_id;
              if (itemId === activeToolItemId) {
                closeCurrentBlock();
                flushPendingTools();
              } else if (pendingTools.has(itemId)) {
                pendingTools.get(itemId).done = true;
              }
            } else if (evt.type === "response.completed" || evt.type === "response.incomplete") {
              const u = extractResponsesUsage(evt.response);
              inputTokens = u.inputTokens;
              outputTokens = u.outputTokens;
              cachedTokens = u.cachedTokens;
              if (evt.type === "response.incomplete") stopReason = "max_tokens";
            } else if (evt.type === "response.failed" || evt.type === "error") {
              streamErr = evt.response?.error?.message || evt.error?.message || "Upstream failed";
              emit("error", { type: "error", error: { type: "api_error", message: streamErr } });
              return;
            }
          }
        }

        if (!isClosed()) {
          closeCurrentBlock();
          for (const [, t] of pendingTools.entries()) {
            currentBlockIndex++;
            emit("content_block_start", { type: "content_block_start", index: currentBlockIndex, content_block: { type: "tool_use", id: t.id, name: t.name, input: {} } });
            if (t.args) emit("content_block_delta", { type: "content_block_delta", index: currentBlockIndex, delta: { type: "input_json_delta", partial_json: t.args } });
            emit("content_block_stop", { type: "content_block_stop", index: currentBlockIndex });
          }
          if (currentBlockIndex < 0) {
            emit("content_block_start", { type: "content_block_start", index: 0, content_block: { type: "text", text: "" } });
            emit("content_block_delta", { type: "content_block_delta", index: 0, delta: { type: "text_delta", text: "" } });
            emit("content_block_stop", { type: "content_block_stop", index: 0 });
          }
          emit("message_delta", {
            type: "message_delta",
            delta: { stop_reason: hasToolUse ? "tool_use" : stopReason, stop_sequence: null },
            usage: { input_tokens: inputTokens, output_tokens: outputTokens, cache_read_input_tokens: cachedTokens }
          });
          emit("message_stop", { type: "message_stop" });
        }
      } catch (err) {
        streamErr = err?.message || "Responses->Anthropic stream interrupted";
        if (!isClosed()) emit("error", { type: "error", error: { type: "api_error", message: streamErr } });
      } finally {
        onFinishUsage({ inputTokens, outputTokens, cachedTokens }, streamErr);
      }
    }
  });
}

function streamChatCompletionsToAnthropic({ reader, abortController, fallbackModel, extraHeaders, onFinishUsage }) {
  const headers = new Headers({
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-cache, no-transform",
    "Connection": "keep-alive",
    ...extraHeaders
  });
  applyCors(headers);

  return createManagedSSEResponse({
    reader,
    abortController,
    headers,
    processor: async ({ safeEnqueue, isClosed, readNext }) => {
      const decoder = new TextDecoder();
      const msgId = `msg_${Date.now()}`;
      let buffer = "";
      let currentBlockIndex = -1;
      let currentBlockType = null;
      let activeOpenAIToolIdx = null;
      let hasToolUse = false;
      let finishReason = "end_turn";
      let inputTokens = 0;
      let outputTokens = 0;
      let cachedTokens = 0;
      let streamErr = null;
      const openAITools = new Map();

      const emit = (event, data) => safeEnqueue(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
      const closeCurrentBlock = () => {
        if (currentBlockIndex >= 0 && currentBlockType !== null) {
          emit("content_block_stop", { type: "content_block_stop", index: currentBlockIndex });
          currentBlockType = null;
          activeOpenAIToolIdx = null;
        }
      };

      try {
        emit("message_start", {
          type: "message_start",
          message: { id: msgId, type: "message", role: "assistant", content: [], model: fallbackModel, stop_reason: null, stop_sequence: null, usage: { input_tokens: 0, output_tokens: 0 } }
        });

        while (!isClosed()) {
          const { done, value } = await readNext();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split("\n");
          buffer = lines.pop() || "";

          for (const rawLine of lines) {
            const line = rawLine.trim();
            if (!line.startsWith("data:")) continue;
            const dataStr = line.slice(5).trim();
            if (!dataStr || dataStr === "[DONE]") continue;

            let parsed;
            try { parsed = JSON.parse(dataStr); } catch { continue; }
            if (parsed.error) {
              streamErr = parsed.error.message || String(parsed.error);
              emit("error", { type: "error", error: { type: "api_error", message: streamErr } });
              return;
            }
            if (parsed.usage) {
              const u = extractChatUsage(parsed);
              inputTokens = u.inputTokens || inputTokens;
              outputTokens = u.outputTokens || outputTokens;
              cachedTokens = u.cachedTokens || cachedTokens;
            }

            const choice = parsed.choices?.[0];
            if (!choice) continue;
            const delta = choice.delta || {};
            const reasoningDelta = delta.reasoning_content || delta.reasoning;

            if (reasoningDelta) {
              if (currentBlockType !== "thinking") {
                closeCurrentBlock();
                currentBlockIndex++;
                currentBlockType = "thinking";
                emit("content_block_start", { type: "content_block_start", index: currentBlockIndex, content_block: { type: "thinking", thinking: "" } });
              }
              emit("content_block_delta", { type: "content_block_delta", index: currentBlockIndex, delta: { type: "thinking_delta", thinking: reasoningDelta } });
            }

            if (delta.content) {
              if (currentBlockType !== "text") {
                closeCurrentBlock();
                currentBlockIndex++;
                currentBlockType = "text";
                emit("content_block_start", { type: "content_block_start", index: currentBlockIndex, content_block: { type: "text", text: "" } });
              }
              emit("content_block_delta", { type: "content_block_delta", index: currentBlockIndex, delta: { type: "text_delta", text: delta.content } });
            }

            if (Array.isArray(delta.tool_calls)) {
              hasToolUse = true;
              for (const tc of delta.tool_calls) {
                const idx = tc.index ?? 0;
                if (!openAITools.has(idx)) {
                  const id = tc.id || `toolu_${Date.now()}_${idx}`;
                  const name = tc.function?.name || "";
                  if (currentBlockType !== "tool_use") {
                    closeCurrentBlock();
                    currentBlockIndex++;
                    currentBlockType = "tool_use";
                    activeOpenAIToolIdx = idx;
                    openAITools.set(idx, { id, name, args: "", emitted: true });
                    emit("content_block_start", { type: "content_block_start", index: currentBlockIndex, content_block: { type: "tool_use", id, name, input: {} } });
                  } else if (activeOpenAIToolIdx !== idx) {
                    openAITools.set(idx, { id, name, args: "", emitted: false });
                  }
                } else {
                  const entry = openAITools.get(idx);
                  if (tc.id && !entry.id) entry.id = tc.id;
                  if (tc.function?.name && !entry.name) entry.name = tc.function.name;
                }
                const argChunk = tc.function?.arguments;
                if (argChunk) {
                  const entry = openAITools.get(idx);
                  if (entry.emitted && activeOpenAIToolIdx === idx) {
                    emit("content_block_delta", { type: "content_block_delta", index: currentBlockIndex, delta: { type: "input_json_delta", partial_json: argChunk } });
                  } else {
                    entry.args += argChunk;
                  }
                }
              }
            }

            if (choice.finish_reason) {
              if (choice.finish_reason === "tool_calls") finishReason = "tool_use";
              else if (choice.finish_reason === "length") finishReason = "max_tokens";
              else finishReason = "end_turn";
            }
          }
        }

        if (!isClosed()) {
          closeCurrentBlock();
          for (const [, entry] of openAITools.entries()) {
            if (entry.emitted) continue;
            currentBlockIndex++;
            emit("content_block_start", { type: "content_block_start", index: currentBlockIndex, content_block: { type: "tool_use", id: entry.id, name: entry.name, input: {} } });
            if (entry.args) emit("content_block_delta", { type: "content_block_delta", index: currentBlockIndex, delta: { type: "input_json_delta", partial_json: entry.args } });
            emit("content_block_stop", { type: "content_block_stop", index: currentBlockIndex });
          }
          if (currentBlockIndex < 0) {
            emit("content_block_start", { type: "content_block_start", index: 0, content_block: { type: "text", text: "" } });
            emit("content_block_delta", { type: "content_block_delta", index: 0, delta: { type: "text_delta", text: "" } });
            emit("content_block_stop", { type: "content_block_stop", index: 0 });
          }
          emit("message_delta", {
            type: "message_delta",
            delta: { stop_reason: hasToolUse ? "tool_use" : finishReason, stop_sequence: null },
            usage: { input_tokens: inputTokens, output_tokens: outputTokens, cache_read_input_tokens: cachedTokens }
          });
          emit("message_stop", { type: "message_stop" });
        }
      } catch (err) {
        streamErr = err?.message || "Chat->Anthropic stream interrupted";
        if (!isClosed()) emit("error", { type: "error", error: { type: "api_error", message: streamErr } });
      } finally {
        onFinishUsage({ inputTokens, outputTokens, cachedTokens }, streamErr);
      }
    }
  });
}

async function collectResponsesFromSSE(reader, fallbackModel, abortController) {
  const decoder = new TextDecoder();
  let buffer = "";
  let completedResponse = null;
  let accumulatedText = "";
  let accumulatedReasoning = "";
  let model = fallbackModel;
  const callsById = new Map();

  try {
    while (true) {
      const { done, value } = await readWithTimeout(reader, CONFIG.STREAM_IDLE_TIMEOUT_MS);
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split("\n");
      buffer = lines.pop() || "";

      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line.startsWith("data:")) continue;
        const dataStr = line.slice(5).trim();
        if (!dataStr || dataStr === "[DONE]") continue;
        let evt;
        try { evt = JSON.parse(dataStr); } catch { continue; }

        if (evt.response?.model) model = evt.response.model;
        if (evt.type === "response.completed" && evt.response) completedResponse = evt.response;
        else if (evt.type === "response.output_text.delta" && evt.delta) accumulatedText += evt.delta;
        else if ((evt.type === "response.reasoning_summary_text.delta" || evt.type === "response.reasoning_text.delta") && evt.delta) accumulatedReasoning += evt.delta;
        else if (evt.type === "response.output_item.added" && evt.item?.type === "function_call") {
          callsById.set(evt.item.id || evt.item.call_id, {
            type: "function_call", id: evt.item.id, call_id: evt.item.call_id || evt.item.id, name: evt.item.name || "", arguments: evt.item.arguments || ""
          });
        } else if (evt.type === "response.function_call_arguments.delta" && evt.delta) {
          const entry = callsById.get(evt.item_id);
          if (entry) entry.arguments += evt.delta;
        } else if (evt.type === "response.output_item.done" && evt.item?.type === "function_call") {
          callsById.set(evt.item.id || evt.item.call_id, evt.item);
        }
      }
    }
  } catch (err) {
    abortController?.abort(err);
  }

  if (completedResponse) return completedResponse;

  const output = [];
  if (accumulatedReasoning) output.push({ type: "reasoning", summary: [{ type: "summary_text", text: accumulatedReasoning }] });
  if (accumulatedText) output.push({ type: "message", role: "assistant", content: [{ type: "output_text", text: accumulatedText }] });
  for (const call of callsById.values()) output.push(call);

  return {
    id: `resp_${Date.now()}`,
    object: "response",
    created_at: Math.floor(Date.now() / 1000),
    status: "completed",
    model,
    output_text: accumulatedText,
    output,
    usage: { input_tokens: 0, output_tokens: 0, total_tokens: 0 }
  };
}

function convertResponsesJsonToChatCompletion(data, fallbackModel) {
  let contentText = typeof data.output_text === "string" ? data.output_text : "";
  const reasoningParts = [];
  const toolCalls = [];

  if (Array.isArray(data.output)) {
    const textParts = [];
    for (const item of data.output) {
      if (item.type === "reasoning" && Array.isArray(item.summary)) {
        for (const s of item.summary) if (s.text) reasoningParts.push(s.text);
      } else if (item.type === "message" && Array.isArray(item.content)) {
        for (const c of item.content) if (c.type === "output_text" || c.type === "text") textParts.push(c.text || "");
      } else if (item.type === "function_call") {
        toolCalls.push({
          id: item.call_id || item.id || `call_${toolCalls.length}`,
          type: "function",
          function: { name: item.name || "", arguments: typeof item.arguments === "string" ? item.arguments : JSON.stringify(item.arguments || {}) }
        });
      }
    }
    if (!contentText && textParts.length > 0) contentText = textParts.join("");
  }

  const message = { role: "assistant", content: contentText || (toolCalls.length ? null : "") };
  if (reasoningParts.length > 0) message.reasoning_content = reasoningParts.join("\n");
  if (toolCalls.length > 0) message.tool_calls = toolCalls;

  const u = extractResponsesUsage(data);
  return {
    id: data.id || `chatcmpl_${Date.now()}`,
    object: "chat.completion",
    created: data.created_at || Math.floor(Date.now() / 1000),
    model: data.model || fallbackModel,
    choices: [{ index: 0, message, finish_reason: toolCalls.length > 0 ? "tool_calls" : "stop" }],
    usage: { prompt_tokens: u.inputTokens, completion_tokens: u.outputTokens, total_tokens: u.inputTokens + u.outputTokens, prompt_tokens_details: { cached_tokens: u.cachedTokens } }
  };
}

function convertResponsesJsonToAnthropic(data, fallbackModel) {
  const content = [];
  let hasToolUse = false;

  if (Array.isArray(data.output)) {
    for (const item of data.output) {
      if (item.type === "reasoning" && Array.isArray(item.summary)) {
        const thinkText = item.summary.map((s) => s.text || "").filter(Boolean).join("\n");
        if (thinkText) content.push({ type: "thinking", thinking: thinkText });
      } else if (item.type === "message" && Array.isArray(item.content)) {
        for (const c of item.content) if ((c.type === "output_text" || c.type === "text") && c.text) content.push({ type: "text", text: c.text });
      } else if (item.type === "function_call") {
        hasToolUse = true;
        let parsedInput = {};
        try { parsedInput = typeof item.arguments === "string" ? JSON.parse(item.arguments || "{}") : item.arguments || {}; } catch {}
        content.push({ type: "tool_use", id: item.call_id || item.id || `toolu_${Date.now()}`, name: item.name || "", input: parsedInput });
      }
    }
  }

  if (content.length === 0 && typeof data.output_text === "string" && data.output_text) content.push({ type: "text", text: data.output_text });
  if (content.length === 0) content.push({ type: "text", text: "" });

  const u = extractResponsesUsage(data);
  return {
    id: data.id || `msg_${Date.now()}`,
    type: "message",
    role: "assistant",
    model: data.model || fallbackModel,
    content,
    stop_reason: hasToolUse ? "tool_use" : "end_turn",
    stop_sequence: null,
    usage: { input_tokens: u.inputTokens, output_tokens: u.outputTokens, cache_read_input_tokens: u.cachedTokens }
  };
}

function convertChatJsonToAnthropic(chat, fallbackModel) {
  const choice = chat.choices?.[0] || {};
  const msg = choice.message || {};
  const content = [];

  if (msg.reasoning_content) content.push({ type: "thinking", thinking: msg.reasoning_content });
  if (msg.content) content.push({ type: "text", text: msg.content });
  if (Array.isArray(msg.tool_calls)) {
    for (const tc of msg.tool_calls) {
      let input = {};
      try { input = JSON.parse(tc.function?.arguments || "{}"); } catch {}
      content.push({ type: "tool_use", id: tc.id || `toolu_${Date.now()}`, name: tc.function?.name || "", input });
    }
  }
  if (content.length === 0) content.push({ type: "text", text: "" });

  const u = extractChatUsage(chat);
  let stopReason = "end_turn";
  if (msg.tool_calls?.length || choice.finish_reason === "tool_calls") stopReason = "tool_use";
  else if (choice.finish_reason === "length") stopReason = "max_tokens";

  return {
    id: chat.id || `msg_${Date.now()}`,
    type: "message",
    role: "assistant",
    model: chat.model || fallbackModel,
    content,
    stop_reason: stopReason,
    stop_sequence: null,
    usage: { input_tokens: u.inputTokens, output_tokens: u.outputTokens, cache_read_input_tokens: u.cachedTokens }
  };
}

// ============================================================================
// MODELS ROUTE (ISOLATE + OPTIONAL KV CACHE + ALIASES)
// ============================================================================
async function handleModelsRoute(request, env, ctx, url, upstreamConfig, modelAliases) {
  const bypassCache = url.searchParams.get("refresh") === "1";

  if (!bypassCache && modelsCache.payload && Date.now() < modelsCache.expiresAt) {
    return jsonResponse(modelsCache.payload, 200, { "X-Cache": "HIT-ISOLATE" });
  }

  if (!bypassCache && env.GATEWAY_KV) {
    try {
      const kvCached = await env.GATEWAY_KV.get("models_cache_v3", "json");
      if (kvCached && Array.isArray(kvCached.data)) {
        modelsCache = { expiresAt: Date.now() + CONFIG.MODELS_CACHE_TTL_MS, payload: kvCached };
        return jsonResponse(kvCached, 200, { "X-Cache": "HIT-KV" });
      }
    } catch {}
  }

  const fetchPromises = upstreamConfig.map(async (upstream) => {
    if (resolveApiType(upstream) === "gemini-web") {
      return fallbackStaticModels(upstream, upstreamConfig.length);
    }

    const keys = Array.isArray(upstream.keys) ? upstream.keys.filter(Boolean) : [];
    if (keys.length === 0) return fallbackStaticModels(upstream, upstreamConfig.length);

    const ordered = selectOrderedKeys(upstream.name, keys, Math.floor(Math.random() * 1000));
    const chosen = ordered[0];
    const targetModelsUrl = `${String(upstream.baseUrl || "").replace(/\/+$/, "")}/models`;
    const headers = buildCleanHeaders(request.headers, chosen.apiKey, false, upstream);

    try {
      const res = await fetchWithTimeout(targetModelsUrl, { method: "GET", headers }, CONFIG.MODELS_TIMEOUT_MS);
      if (res.ok) {
        const rawData = await res.json();
        const rawList = Array.isArray(rawData)
          ? rawData
          : (rawData && Array.isArray(rawData.data) ? rawData.data : (Array.isArray(rawData?.models) ? rawData.models : []));
        return rawList.filter((m) => m && (m.id || m.name)).map((m) => {
          const baseId = String(m.id || m.name).replace(/\s*\(.*?\)/g, "").trim();
          const displayId = upstreamConfig.length > 1 ? `${baseId} (${upstream.name})` : baseId;
          return { ...m, id: displayId, owned_by: upstream.name };
        });
      }
    } catch {}
    return fallbackStaticModels(upstream, upstreamConfig.length);
  });

  const results = await Promise.allSettled(fetchPromises);
  const finalModels = [];
  for (const [alias, target] of Object.entries(modelAliases)) {
    finalModels.push({ id: alias, object: "model", owned_by: `alias -> ${target}` });
  }
  for (const r of results) {
    if (r.status === "fulfilled" && Array.isArray(r.value)) finalModels.push(...r.value);
  }

  const uniqueModels = Array.from(new Map(finalModels.map((item) => [item.id, item])).values());
  const payload = { object: "list", data: uniqueModels };

  if (uniqueModels.length > 0) {
    modelsCache = { expiresAt: Date.now() + CONFIG.MODELS_CACHE_TTL_MS, payload };
    if (env.GATEWAY_KV) {
      ctx.waitUntil(
        env.GATEWAY_KV.put("models_cache_v3", JSON.stringify(payload), {
          expirationTtl: Math.max(60, Math.floor(CONFIG.MODELS_CACHE_TTL_MS / 1000))
        }).catch(() => {})
      );
    }
  }

  return jsonResponse(payload, 200, { "X-Cache": "MISS" });
}

// ============================================================================
// AUTHENTICATION & VIRTUAL KEY RPM CHECK
// ============================================================================
async function authenticateRequest(clientKey, env) {
  const hasMasterAuth = Boolean(env.WORKER_AUTH_KEY);
  const masterKeys = hasMasterAuth
    ? String(env.WORKER_AUTH_KEY).split(",").map((k) => k.trim()).filter(Boolean)
    : [];

  if (clientKey && masterKeys.includes(clientKey)) {
    return { ok: true, keyLabel: "master" };
  }

  if (clientKey && localState.virtualKeys && localState.virtualKeys[clientKey]) {
    const vk = localState.virtualKeys[clientKey];
    if (!vk.enabled) {
      return { ok: false, status: 403, type: "authentication_error", message: "Virtual API Key đã bị khóa." };
    }
    if (vk.rpm > 0) {
      const rpmOk = await checkVirtualKeyRpm(env, clientKey, vk.rpm);
      if (!rpmOk) {
        return { ok: false, status: 429, type: "rate_limit_error", message: `Vượt giới hạn ${vk.rpm} RPM cho Virtual Key '${vk.name}'.` };
      }
    }
    return { ok: true, keyLabel: `vk:${vk.name}` };
  }

  if (!hasMasterAuth && Object.keys(localState.virtualKeys || {}).length === 0) {
    return { ok: true, keyLabel: "open" };
  }

  return { ok: false, status: 401, type: "authentication_error", message: "Unauthorized: Invalid Worker or Virtual API Key" };
}

function getAdminSecret(env) {
  if (env.ADMIN_KEY) return String(env.ADMIN_KEY).trim();
  if (env.WORKER_AUTH_KEY) return String(env.WORKER_AUTH_KEY).split(",")[0].trim();
  return "";
}

// ============================================================================
// DURABLE OBJECT COMMUNICATION & LOCAL MIRROR
// ============================================================================
function getDOStub(env) {
  if (!env.GATEWAY_STATE) return null;
  const id = env.GATEWAY_STATE.idFromName("global-gateway-v3");
  return env.GATEWAY_STATE.get(id);
}

async function syncLocalStateFromDO(env, force = false) {
  const stub = getDOStub(env);
  if (!stub) return;
  if (!force && Date.now() - localState.syncedAt < CONFIG.STATE_SYNC_TTL_MS) return;

  try {
    const res = await stub.fetch("https://do.internal/snapshot");
    if (res.ok) {
      const snap = await res.json();
      localState.keyHealth = snap.keyHealth || {};
      localState.geminiDaily = snap.geminiDaily || { date: getUtcDateKey(), counts: {} };
      localState.runtimeCookiesMeta = Array.isArray(snap.runtimeCookiesMeta) ? snap.runtimeCookiesMeta : [];
      localState.runtimeCookieOnly = Boolean(snap.runtimeCookieOnly);
      localState.stats = snap.stats || localState.stats;
      localState.virtualKeys = snap.virtualKeys || {};
      localState.logs = snap.logs || [];
      localState.syncedAt = Date.now();
    }
  } catch {}
}

async function checkVirtualKeyRpm(env, token, rpmLimit) {
  const stub = getDOStub(env);
  if (!stub) return true;
  try {
    const res = await stub.fetch("https://do.internal/check-rpm", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token, rpmLimit })
    });
    if (res.ok) {
      const data = await res.json();
      return Boolean(data.allowed);
    }
  } catch {}
  return true;
}

function reportKeyOutcome(env, ctx, payload) {
  applyKeyOutcomeToState(localState, payload);
  const stub = getDOStub(env);
  if (stub && ctx) {
    ctx.waitUntil(
      stub.fetch("https://do.internal/report-key", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      }).catch(() => {})
    );
  }
}

function recordRequestLog(env, ctx, entry) {
  applyLogToState(localState, entry);
  const stub = getDOStub(env);
  if (stub && ctx) {
    ctx.waitUntil(
      stub.fetch("https://do.internal/report-log", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(entry)
      }).catch(() => {})
    );
  }
}

function applyKeyOutcomeToState(target, p) {
  if (!p?.keyId) return;
  const now = Date.now();
  const cur = target.keyHealth[p.keyId] || {
    keyId: p.keyId,
    upstream: p.upstream || "unknown",
    keyMask: p.keyMask || "***",
    okCount: 0,
    errCount: 0,
    consecutiveErrors: 0,
    ewmaTtfbMs: 0,
    cooldownUntil: 0,
    lastStatus: 0,
    lastError: "",
    updatedAt: now
  };

  cur.updatedAt = now;
  if (p.upstream) cur.upstream = p.upstream;
  if (p.keyMask) cur.keyMask = p.keyMask;

  if (p.ok) {
    cur.okCount += 1;
    cur.consecutiveErrors = 0;
    cur.cooldownUntil = 0;
    cur.lastStatus = 200;
    cur.lastError = "";
    if (typeof p.ttfbMs === "number" && p.ttfbMs > 0) {
      cur.ewmaTtfbMs = cur.ewmaTtfbMs
        ? Math.round(CONFIG.EWMA_ALPHA * p.ttfbMs + (1 - CONFIG.EWMA_ALPHA) * cur.ewmaTtfbMs)
        : Math.round(p.ttfbMs);
    }
  } else {
    cur.errCount += 1;
    cur.consecutiveErrors += 1;
    cur.lastStatus = p.status || 500;
    cur.lastError = String(p.error || "Unknown error").slice(0, 140);
    const baseCd = p.cooldownMs || CONFIG.COOLDOWN_TRANSIENT_BASE_MS;
    const multiplier = Math.min(Math.pow(2, Math.max(0, cur.consecutiveErrors - 1)), 4);
    const finalCd = p.status === 401 || p.status === 403 ? baseCd : Math.min(baseCd * multiplier, 60 * 60 * 1000);
    cur.cooldownUntil = Math.max(cur.cooldownUntil, now + finalCd);
  }

  target.keyHealth[p.keyId] = cur;
}

function applyLogToState(target, entry) {
  target.stats.requests += 1;
  if (entry.status >= 200 && entry.status < 300 && !entry.error) target.stats.success += 1;
  else target.stats.errors += 1;
  target.stats.failovers += entry.failovers || 0;
  target.stats.inputTokens += entry.inputTokens || 0;
  target.stats.outputTokens += entry.outputTokens || 0;
  target.stats.cachedTokens += entry.cachedTokens || 0;

  target.logs.unshift(entry);
  if (target.logs.length > CONFIG.MAX_RECENT_LOGS) target.logs.length = CONFIG.MAX_RECENT_LOGS;
}

// ============================================================================
// DURABLE OBJECT CLASS: GatewayState
// ============================================================================
export class GatewayState {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.loaded = false;
    this.dirty = false;
    this.cookiesDirty = false;
    this.lastFlushAt = 0;
    this.data = {
      keyHealth: {},
      geminiDaily: { date: getUtcDateKey(), counts: {} },
      runtimeCookiesMeta: [],
      runtimeCookieOnly: false,
      stats: { requests: 0, success: 0, errors: 0, failovers: 0, inputTokens: 0, outputTokens: 0, cachedTokens: 0 },
      virtualKeys: {},
      logs: []
    };
    this.runtimeCookieSecrets = {};
    this.rotatedCookies = {};
    this.rpmBuckets = new Map();
    this.geminiSessions = new Map();
    this.geminiBusyUntil = new Map();
    this.geminiLastReqAt = new Map();
    this.geminiRpmBuckets = new Map();
    this.geminiThreads = new Map();
    this.geminiAnswerCache = new Map();
  }

  async ensureLoaded() {
    if (this.loaded) return;
    const [saved, secrets, rotated] = await Promise.all([
      this.state.storage.get("gateway_state_v3"),
      this.state.storage.get("gemini_runtime_secrets_v3"),
      this.state.storage.get("gemini_rotated_cookies_v3")
    ]);
    if (saved && typeof saved === "object") {
      this.data = {
        keyHealth: saved.keyHealth || {},
        geminiDaily: saved.geminiDaily || { date: getUtcDateKey(), counts: {} },
        runtimeCookiesMeta: Array.isArray(saved.runtimeCookiesMeta) ? saved.runtimeCookiesMeta : [],
        runtimeCookieOnly: Boolean(saved.runtimeCookieOnly),
        stats: saved.stats || this.data.stats,
        virtualKeys: saved.virtualKeys || {},
        logs: Array.isArray(saved.logs) ? saved.logs : []
      };
    }
    this.runtimeCookieSecrets = (secrets && typeof secrets === "object") ? secrets : {};
    this.rotatedCookies = (rotated && typeof rotated === "object") ? rotated : {};
    this.loaded = true;
  }

  async flushIfNeeded(force = false) {
    const now = Date.now();
    if (this.dirty && (force || now - this.lastFlushAt > 5000)) {
      this.dirty = false;
      this.lastFlushAt = now;
      await this.state.storage.put("gateway_state_v3", this.data);
    }
    if (this.cookiesDirty && (force || now - this.lastFlushAt > 5000)) {
      this.cookiesDirty = false;
      await this.state.storage.put("gemini_rotated_cookies_v3", this.rotatedCookies);
    }
  }

  async fetch(request) {
    await this.ensureLoaded();
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/snapshot" && request.method === "GET") {
      const today = getUtcDateKey();
      if (this.data.geminiDaily.date !== today) {
        this.data.geminiDaily = { date: today, counts: {} };
      }
      return Response.json(this.data);
    }

    if (path === "/report-key" && request.method === "POST") {
      const payload = await request.json();
      applyKeyOutcomeToState(this.data, payload);
      this.dirty = true;
      await this.flushIfNeeded(false);
      return Response.json({ ok: true });
    }

    if (path === "/report-log" && request.method === "POST") {
      const entry = await request.json();
      applyLogToState(this.data, entry);
      this.dirty = true;
      await this.flushIfNeeded(false);
      return Response.json({ ok: true });
    }

    if (path === "/check-rpm" && request.method === "POST") {
      const { token, rpmLimit } = await request.json();
      const now = Date.now();
      const cutoff = now - 60000;
      const arr = (this.rpmBuckets.get(token) || []).filter((t) => t > cutoff);
      if (arr.length >= rpmLimit) {
        this.rpmBuckets.set(token, arr);
        return Response.json({ allowed: false, current: arr.length });
      }
      arr.push(now);
      this.rpmBuckets.set(token, arr);
      return Response.json({ allowed: true, current: arr.length });
    }

    if (path === "/reset-key" && request.method === "POST") {
      const { keyId } = await request.json();
      if (keyId === "ALL") {
        for (const k of Object.values(this.data.keyHealth)) {
          k.cooldownUntil = 0;
          k.consecutiveErrors = 0;
          k.lastError = "";
        }
        this.geminiSessions.clear();
        this.geminiBusyUntil.clear();
        this.geminiThreads.clear();
        this.geminiAnswerCache.clear();
        this.rotatedCookies = {};
        await this.state.storage.put("gemini_rotated_cookies_v3", {});
      } else if (this.data.keyHealth[keyId]) {
        this.data.keyHealth[keyId].cooldownUntil = 0;
        this.data.keyHealth[keyId].consecutiveErrors = 0;
        this.data.keyHealth[keyId].lastError = "";
        this.geminiSessions.delete(keyId);
        this.geminiBusyUntil.delete(keyId);
        delete this.rotatedCookies[keyId];
        await this.state.storage.put("gemini_rotated_cookies_v3", this.rotatedCookies);
      }
      await this.flushIfNeeded(true);
      return Response.json({ ok: true });
    }

    if (path === "/runtime-cookies" && request.method === "POST") {
      const body = await request.json();
      if (body.action === "add") {
        const rawCookie = String(body.cookie || "").trim();
        if (rawCookie.length < 20) {
          return Response.json({ ok: false, error: "Chuỗi cookie quá ngắn" }, { status: 400 });
        }
        const id = `rc_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
        const keyId = `gemini-web:rt_${id}`;
        const label = String(body.label || `Cookie ${this.data.runtimeCookiesMeta.length + 1}`).slice(0, 32);
        this.data.runtimeCookiesMeta.push({
          id,
          label,
          keyId,
          keyMask: maskApiKey(rawCookie),
          enabled: true,
          addedAt: Date.now()
        });
        this.runtimeCookieSecrets[id] = rawCookie;
        await this.state.storage.put("gemini_runtime_secrets_v3", this.runtimeCookieSecrets);
        this.dirty = true;
        await this.flushIfNeeded(true);
        return Response.json({ ok: true, id });
      }
      if (body.action === "toggle") {
        const entry = this.data.runtimeCookiesMeta.find((c) => c.id === body.id);
        if (entry) {
          entry.enabled = !entry.enabled;
          this.dirty = true;
          await this.flushIfNeeded(true);
          return Response.json({ ok: true });
        }
      }
      if (body.action === "delete") {
        const idx = this.data.runtimeCookiesMeta.findIndex((c) => c.id === body.id);
        if (idx >= 0) {
          const [removed] = this.data.runtimeCookiesMeta.splice(idx, 1);
          delete this.runtimeCookieSecrets[removed.id];
          delete this.rotatedCookies[removed.keyId];
          this.geminiSessions.delete(removed.keyId);
          this.geminiBusyUntil.delete(removed.keyId);
          await Promise.all([
            this.state.storage.put("gemini_runtime_secrets_v3", this.runtimeCookieSecrets),
            this.state.storage.put("gemini_rotated_cookies_v3", this.rotatedCookies)
          ]);
          this.dirty = true;
          await this.flushIfNeeded(true);
          return Response.json({ ok: true });
        }
      }
      if (body.action === "set_only") {
        this.data.runtimeCookieOnly = Boolean(body.only);
        this.dirty = true;
        await this.flushIfNeeded(true);
        return Response.json({ ok: true });
      }
      return Response.json({ ok: false, error: "Invalid action" }, { status: 400 });
    }

    if (path === "/virtual-keys" && request.method === "POST") {
      const body = await request.json();
      if (body.action === "create") {
        const token = `sk-gw-${crypto.randomUUID().replace(/-/g, "").slice(0, 24)}`;
        this.data.virtualKeys[token] = {
          name: String(body.name || "client").slice(0, 40),
          rpm: Math.max(0, Number(body.rpm || 0)),
          enabled: true,
          createdAt: Date.now()
        };
        this.dirty = true;
        await this.flushIfNeeded(true);
        return Response.json({ ok: true, token });
      }
      if (body.action === "toggle" && this.data.virtualKeys[body.token]) {
        this.data.virtualKeys[body.token].enabled = !this.data.virtualKeys[body.token].enabled;
        this.dirty = true;
        await this.flushIfNeeded(true);
        return Response.json({ ok: true });
      }
      if (body.action === "delete" && this.data.virtualKeys[body.token]) {
        delete this.data.virtualKeys[body.token];
        this.dirty = true;
        await this.flushIfNeeded(true);
        return Response.json({ ok: true });
      }
      return Response.json({ ok: false, error: "Invalid action" }, { status: 400 });
    }

    if (path === "/clear-stats" && request.method === "POST") {
      this.data.stats = { requests: 0, success: 0, errors: 0, failovers: 0, inputTokens: 0, outputTokens: 0, cachedTokens: 0 };
      this.data.logs = [];
      this.dirty = true;
      await this.flushIfNeeded(true);
      return Response.json({ ok: true });
    }

    if (path === "/gemini-web/generate" && request.method === "POST") {
      const reqData = await request.json();
      return handleGeminiWebInDO(this, reqData);
    }

    return new Response("Not Found", { status: 404 });
  }
}

// ============================================================================
// ADMIN ROUTES, MODELS EXPLORER API & BUILT-IN DASHBOARD (/admin)
// ============================================================================
async function handleAdminRoute(request, env, url, rawPath) {
  if (rawPath === "/admin" && request.method === "GET") {
    return new Response(renderAdminHTML(), {
      status: 200,
      headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }
    });
  }

  const adminSecret = getAdminSecret(env);
  const provided = extractClientApiKey(request) || url.searchParams.get("key") || "";
  if (adminSecret && provided !== adminSecret) {
    return jsonResponse({ error: "Unauthorized Admin Key" }, 401);
  }

  const stub = getDOStub(env);

  if (rawPath === "/admin/api/state" && request.method === "GET") {
    await syncLocalStateFromDO(env, true);
    const parsedCfg = parseUpstreamConfig(env.UPSTREAM_CONFIG);
    const today = getUtcDateKey();
    const dailyCounts = localState.geminiDaily?.date === today ? (localState.geminiDaily.counts || {}) : {};

    const upstreams = (parsedCfg.data || []).map((u) => {
      const isGWeb = resolveApiType(u) === "gemini-web";
      const antiBan = isGWeb ? resolveGeminiAntiBan(u) : null;
      const envKeysList = (Array.isArray(u.keys) ? u.keys.filter(Boolean) : []).map((k) => {
        const keyId = makeKeyId(u.name, k);
        const h = localState.keyHealth[keyId] || {};
        return {
          keyId,
          upstream: u.name,
          keyMask: maskApiKey(k),
          okCount: h.okCount || 0,
          errCount: h.errCount || 0,
          dailyUsed: isGWeb ? (dailyCounts[keyId] || 0) : null,
          dailyCap: isGWeb ? antiBan.maxRpdPerCookie : null,
          ewmaTtfbMs: h.ewmaTtfbMs || 0,
          cooldownUntil: h.cooldownUntil || 0,
          lastStatus: h.lastStatus || 0,
          lastError: h.lastError || ""
        };
      });

      const rtKeysList = isGWeb
        ? (localState.runtimeCookiesMeta || []).map((rc) => {
            const h = localState.keyHealth[rc.keyId] || {};
            return {
              keyId: rc.keyId,
              upstream: `${u.name} [Hot-Swap]`,
              keyMask: `${rc.label} (${rc.keyMask})`,
              okCount: h.okCount || 0,
              errCount: h.errCount || 0,
              dailyUsed: dailyCounts[rc.keyId] || 0,
              dailyCap: antiBan.maxRpdPerCookie,
              ewmaTtfbMs: h.ewmaTtfbMs || 0,
              cooldownUntil: h.cooldownUntil || 0,
              lastStatus: h.lastStatus || 0,
              lastError: h.lastError || ""
            };
          })
        : [];

      return {
        name: u.name,
        apiType: resolveApiType(u),
        priority: u.priority ?? 100,
        keysCount: envKeysList.length + rtKeysList.length,
        fallbacks: u.fallbackUpstreams || [],
        keys: [...rtKeysList, ...envKeysList]
      };
    });

    const runtimeCookies = (localState.runtimeCookiesMeta || []).map((rc) => ({
      ...rc,
      dailyUsed: dailyCounts[rc.keyId] || 0
    }));

    return jsonResponse({
      version: CONFIG.VERSION,
      now: Date.now(),
      storageMode: stub ? "Durable Object (Global)" : "Isolate Memory (Local)",
      kvEnabled: Boolean(env.GATEWAY_KV),
      aliases: parseModelAliases(env.MODEL_ALIASES),
      runtimeCookies,
      runtimeCookieOnly: localState.runtimeCookieOnly,
      upstreams,
      stats: localState.stats,
      virtualKeys: localState.virtualKeys,
      logs: localState.logs
    });
  }

  if (rawPath === "/admin/api/models" && request.method === "GET") {
    const forceRefresh = url.searchParams.get("refresh") === "1";
    const result = await fetchAdminModelsDetail(request, env, forceRefresh);
    return jsonResponse(result, result.error ? 500 : 200);
  }

  if (rawPath === "/admin/api/runtime-cookies" && request.method === "POST") {
    if (!stub) return jsonResponse({ ok: false, error: "Cần bật Durable Object GATEWAY_STATE để dùng Hot-Swap Cookie" }, 400);
    const body = await request.json();
    const r = await stub.fetch("https://do.internal/runtime-cookies", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    });
    const data = await r.json();
    await syncLocalStateFromDO(env, true);
    return jsonResponse(data, r.status);
  }

  if (rawPath === "/admin/api/reset-key" && request.method === "POST") {
    const body = await request.json();
    if (stub) {
      await stub.fetch("https://do.internal/reset-key", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      });
    } else if (body.keyId === "ALL") {
      for (const k of Object.values(localState.keyHealth)) { k.cooldownUntil = 0; k.consecutiveErrors = 0; k.lastError = ""; }
    } else if (localState.keyHealth[body.keyId]) {
      localState.keyHealth[body.keyId].cooldownUntil = 0;
      localState.keyHealth[body.keyId].consecutiveErrors = 0;
      localState.keyHealth[body.keyId].lastError = "";
    }
    await syncLocalStateFromDO(env, true);
    return jsonResponse({ ok: true });
  }

  if (rawPath === "/admin/api/virtual-keys" && request.method === "POST") {
    const body = await request.json();
    if (stub) {
      const r = await stub.fetch("https://do.internal/virtual-keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      });
      const data = await r.json();
      await syncLocalStateFromDO(env, true);
      return jsonResponse(data, r.status);
    }
    return jsonResponse({ ok: false, error: "Durable Object unavailable" }, 400);
  }

  if (rawPath === "/admin/api/clear-stats" && request.method === "POST") {
    if (stub) await stub.fetch("https://do.internal/clear-stats", { method: "POST" });
    else {
      localState.stats = { requests: 0, success: 0, errors: 0, failovers: 0, inputTokens: 0, outputTokens: 0, cachedTokens: 0 };
      localState.logs = [];
    }
    await syncLocalStateFromDO(env, true);
    return jsonResponse({ ok: true });
  }

  return jsonResponse({ error: "Not Found" }, 404);
}

async function fetchAdminModelsDetail(request, env, forceRefresh = false) {
  const cfg = parseUpstreamConfig(env.UPSTREAM_CONFIG);
  if (cfg.error) return { error: cfg.error, upstreams: [], models: [] };

  const upstreamConfig = cfg.data;
  const modelAliases = parseModelAliases(env.MODEL_ALIASES);
  const totalUpstreams = upstreamConfig.length;

  const perUpstreamResults = await Promise.all(upstreamConfig.map(async (upstream) => {
    const startedAt = Date.now();
    const rawKeys = Array.isArray(upstream.keys) ? upstream.keys.filter(Boolean) : [];
    const baseUrlClean = String(upstream.baseUrl || "").replace(/\/+$/, "");
    const targetModelsUrl = `${baseUrlClean}/models`;

    if (resolveApiType(upstream) === "gemini-web") {
      const staticList = fallbackStaticModels(upstream, totalUpstreams).map((m) => ({
        rawId: String(m.id).replace(/\s*\(.*?\)/g, "").trim(),
        displayId: m.id,
        upstream: upstream.name,
        ownedBy: upstream.name,
        created: 0,
        source: "static"
      }));
      return {
        name: upstream.name,
        baseUrl: baseUrlClean || "https://gemini.google.com",
        apiType: "gemini-web",
        status: staticList.length ? "live" : "error",
        httpStatus: 200,
        latencyMs: 0,
        count: staticList.length,
        error: staticList.length ? "" : "Hãy khai báo mảng models trong UPSTREAM_CONFIG",
        models: staticList
      };
    }

    if (rawKeys.length === 0) {
      const staticList = fallbackStaticModels(upstream, totalUpstreams).map((m) => ({
        rawId: String(m.id).replace(/\s*\(.*?\)/g, "").trim(),
        displayId: m.id,
        upstream: upstream.name,
        ownedBy: upstream.name,
        created: 0,
        source: "static"
      }));
      return { name: upstream.name, baseUrl: baseUrlClean, apiType: resolveApiType(upstream), status: staticList.length ? "fallback" : "error", httpStatus: 0, latencyMs: 0, count: staticList.length, error: "Chưa cấu hình API key", models: staticList };
    }

    const orderedKeys = selectOrderedKeys(upstream.name, rawKeys, Math.floor(Math.random() * 1000)).slice(0, 3);
    let lastHttpStatus = 0;
    let lastError = "";

    for (const keyEntry of orderedKeys) {
      const headers = buildCleanHeaders(request.headers, keyEntry.apiKey, false, upstream);
      try {
        const res = await fetchWithTimeout(targetModelsUrl, { method: "GET", headers }, CONFIG.MODELS_TIMEOUT_MS);
        lastHttpStatus = res.status;
        if (res.ok) {
          const rawData = await res.json();
          const rawList = Array.isArray(rawData)
            ? rawData
            : (rawData && Array.isArray(rawData.data) ? rawData.data : (Array.isArray(rawData?.models) ? rawData.models : []));
          const liveModels = rawList
            .filter((m) => m && (m.id || m.name))
            .map((m) => {
              const rawId = String(m.id || m.name).replace(/\s*\(.*?\)/g, "").trim();
              const displayId = totalUpstreams > 1 ? `${rawId} (${upstream.name})` : rawId;
              return { rawId, displayId, upstream: upstream.name, ownedBy: m.owned_by || upstream.name, created: m.created || 0, source: "live" };
            })
            .sort((a, b) => a.rawId.localeCompare(b.rawId));

          return { name: upstream.name, baseUrl: baseUrlClean, apiType: resolveApiType(upstream), status: "live", httpStatus: res.status, latencyMs: Date.now() - startedAt, count: liveModels.length, error: "", models: liveModels };
        }
        const snippet = await res.text().then((t) => t.slice(0, 140)).catch(() => "");
        lastError = `HTTP ${res.status}${snippet ? `: ${snippet}` : ""}`;
      } catch (err) {
        lastError = err?.message || "Fetch timeout / network error";
      }
    }

    const staticList = fallbackStaticModels(upstream, totalUpstreams).map((m) => ({
      rawId: String(m.id).replace(/\s*\(.*?\)/g, "").trim(),
      displayId: m.id,
      upstream: upstream.name,
      ownedBy: upstream.name,
      created: 0,
      source: "static"
    }));
    return { name: upstream.name, baseUrl: baseUrlClean, apiType: resolveApiType(upstream), status: staticList.length ? "fallback" : "error", httpStatus: lastHttpStatus, latencyMs: Date.now() - startedAt, count: staticList.length, error: lastError || "Không lấy được danh sách model", models: staticList };
  }));

  const aliasEntries = Object.entries(modelAliases).map(([alias, target]) => ({
    rawId: alias, displayId: alias, upstream: "alias", ownedBy: `alias -> ${target}`, created: 0, source: "alias"
  }));

  const allModels = [...aliasEntries];
  for (const u of perUpstreamResults) allModels.push(...u.models);

  if (forceRefresh && allModels.length > 0) {
    const cacheItems = Array.from(new Map(allModels.map((m) => [m.displayId, { id: m.displayId, object: "model", owned_by: m.ownedBy }])).values());
    const cachePayload = { object: "list", data: cacheItems };
    modelsCache = { expiresAt: Date.now() + CONFIG.MODELS_CACHE_TTL_MS, payload: cachePayload };
    if (env.GATEWAY_KV) {
      await env.GATEWAY_KV.put("models_cache_v3", JSON.stringify(cachePayload), {
        expirationTtl: Math.max(60, Math.floor(CONFIG.MODELS_CACHE_TTL_MS / 1000))
      }).catch(() => {});
    }
  }

  return { fetchedAt: Date.now(), totalModels: allModels.length, upstreams: perUpstreamResults.map(({ models, ...meta }) => meta), models: allModels };
}

function renderAdminHTML() {
  return `<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI Gateway v3.4 — Admin Dashboard</title>
<style>
  :root { --bg:#0b0f17; --card:#121826; --border:#1f2937; --text:#e5e7eb; --muted:#9ca3af; --accent:#3b82f6; --green:#10b981; --yellow:#f59e0b; --red:#ef4444; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); font-size:14px; }
  header { display:flex; justify-content:space-between; align-items:center; padding:14px 24px; background:var(--card); border-bottom:1px solid var(--border); flex-wrap:wrap; gap:12px; }
  h1 { margin:0; font-size:18px; display:flex; align-items:center; gap:10px; }
  .badge { font-size:11px; padding:3px 8px; border-radius:999px; font-weight:600; background:#1e293b; color:#93c5fd; }
  .badge.ok { background:#064e3b; color:#6ee7b7; }
  .badge.warn { background:#78350f; color:#fcd34d; }
  .badge.err { background:#7f1d1d; color:#fca5a5; }
  main { max-width:1360px; margin:0 auto; padding:20px; display:grid; gap:18px; }
  .tabs { display:flex; gap:8px; border-bottom:1px solid var(--border); padding-bottom:10px; }
  .tab-btn { background:transparent; border:1px solid transparent; color:var(--muted); padding:8px 16px; border-radius:8px; cursor:pointer; font-size:13px; font-weight:600; }
  .tab-btn:hover { color:var(--text); background:#161e2e; }
  .tab-btn.active { background:#1e293b; border-color:#334155; color:#fff; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:14px; }
  .up-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:12px; margin-bottom:16px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; }
  .up-card { background:#0f172a; border:1px solid var(--border); border-radius:8px; padding:12px; }
  .stat-label { color:var(--muted); font-size:12px; margin-bottom:6px; }
  .stat-val { font-size:24px; font-weight:700; }
  .stat-sub { color:var(--muted); font-size:12px; margin-top:4px; }
  .section-head { display:flex; justify-content:space-between; align-items:center; margin-bottom:12px; flex-wrap:wrap; gap:10px; }
  .section-head h2 { margin:0; font-size:15px; }
  button { background:#1f2937; color:var(--text); border:1px solid #374151; padding:6px 12px; border-radius:6px; cursor:pointer; font-size:12px; font-weight:600; }
  button:hover { background:#374151; }
  button.primary { background:var(--accent); border-color:var(--accent); color:#fff; }
  button.danger { background:#7f1d1d; border-color:#991b1b; color:#fecaca; }
  input, select { background:#0f172a; color:var(--text); border:1px solid #334155; padding:7px 10px; border-radius:6px; font-size:13px; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:9px 10px; border-bottom:1px solid var(--border); }
  th { color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase; }
  .mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }
  .table-wrap { overflow-x:auto; }
  #loginBox { max-width:380px; margin:100px auto; text-align:center; }
  .row-actions { display:flex; gap:6px; flex-wrap:wrap; align-items:center; }
  .stack { display:grid; gap:18px; }
  .hidden { display:none !important; }
  #toast { position:fixed; bottom:20px; right:20px; background:#065f46; color:#ecfdf5; padding:9px 14px; border-radius:8px; font-size:13px; font-weight:600; box-shadow:0 8px 24px rgba(0,0,0,.4); opacity:0; transition:opacity .2s; pointer-events:none; }
  #toast.show { opacity:1; }
</style>
</head>
<body>
<div id="loginBox" class="card">
  <h2 style="margin-top:0">AI Gateway v3.4 Admin</h2>
  <p style="color:var(--muted);font-size:13px">Nhập <b>ADMIN_KEY</b> (hoặc WORKER_AUTH_KEY) để đăng nhập.</p>
  <input id="adminKeyInput" type="password" placeholder="Admin Key..." style="width:100%;margin-bottom:12px" onkeydown="if(event.key==='Enter')doLogin()">
  <button class="primary" style="width:100%;padding:9px" onclick="doLogin()">Đăng nhập</button>
  <p id="loginErr" style="color:var(--red);font-size:12px"></p>
</div>

<div id="app" class="hidden">
  <header>
    <h1>⚡ AI Gateway <span id="verBadge" class="badge">v3.4</span> <span id="storageBadge" class="badge">...</span></h1>
    <div class="row-actions">
      <button onclick="loadState()">↻ Làm mới</button>
      <button onclick="resetKey('ALL')">Mở khóa Key & Xóa Cache</button>
      <button class="danger" onclick="clearStats()">Xóa Logs/Stats</button>
      <button onclick="logout()">Thoát</button>
    </div>
  </header>

  <main>
    <div class="tabs">
      <button id="tabBtn-overview" class="tab-btn active" onclick="switchTab('overview')">📊 Tổng quan & Anti-Ban</button>
      <button id="tabBtn-models" class="tab-btn" onclick="switchTab('models')">🤖 Models API <span id="modelsCountBadge" class="badge" style="margin-left:4px">-</span></button>
    </div>

    <div id="tab-overview" class="stack">
      <div class="grid">
        <div class="card"><div class="stat-label">Tổng Requests</div><div class="stat-val" id="stReq">0</div><div class="stat-sub" id="stRate">Success: 100%</div></div>
        <div class="card"><div class="stat-label">Failovers đã cứu</div><div class="stat-val" id="stFailover">0</div><div class="stat-sub" id="stErr">Errors: 0</div></div>
        <div class="card"><div class="stat-label">Input / Output Tokens</div><div class="stat-val" id="stTok">0</div><div class="stat-sub" id="stCache">Cached: 0</div></div>
        <div class="card"><div class="stat-label">API Keys / Cookies</div><div class="stat-val" id="stKeys">0/0</div><div class="stat-sub" id="stKv">KV Cache: Off</div></div>
      </div>

      <div class="card">
        <div class="section-head">
          <h2>🍪 Gemini Web Cookies (Hot-Swap không cần sửa Secret)</h2>
          <label style="font-size:12px;color:var(--muted);display:flex;align-items:center;gap:6px;cursor:pointer">
            <input id="rtOnlyChk" type="checkbox" onchange="toggleRuntimeOnly(this.checked)"> Chỉ dùng Hot-Swap Cookies (bỏ qua cookie Secret)
          </label>
        </div>
        <div class="row-actions" style="margin-bottom:12px">
          <input id="rcLabel" placeholder="Nhãn (vd: Gmail phụ 1)" style="width:180px">
          <input id="rcCookie" type="password" placeholder="Dán chuỗi Cookie Gemini (__Secure-1PSID=...; __Secure-1PSIDTS=...)" style="flex:1;min-width:260px">
          <button class="primary" onclick="addRuntimeCookie()">+ Nạp Cookie</button>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Nhãn</th><th>Preview</th><th>Đã dùng hôm nay</th><th>Trạng thái</th><th>Thao tác</th></tr></thead>
            <tbody id="rcTbody"></tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="section-head">
          <h2>🔑 Sức khỏe Key & Hạn mức Anti-Ban (RPD)</h2>
          <span style="color:var(--muted);font-size:12px">Tự làm mới mỗi 5 giây</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Upstream</th><th>Key / Cookie</th><th>Trạng thái</th><th>RPD hôm nay</th><th>EWMA TTFB</th><th>OK / Lỗi</th><th>Lỗi gần nhất</th><th>Thao tác</th></tr></thead>
            <tbody id="keysTbody"></tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="section-head">
          <h2>🎟️ Virtual Keys & Giới hạn RPM</h2>
          <div class="row-actions">
            <input id="vkName" placeholder="Tên App (vd: daitailoc-web)">
            <input id="vkRpm" type="number" min="0" value="30" style="width:90px" title="0 = không giới hạn">
            <button class="primary" onclick="createVK()">+ Tạo Key</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Tên</th><th>Virtual Token</th><th>RPM Limit</th><th>Trạng thái</th><th>Thao tác</th></tr></thead>
            <tbody id="vkTbody"></tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="section-head"><h2>📜 Request Logs gần nhất (100 dòng)</h2></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Thời gian</th><th>Client</th><th>Model</th><th>Upstream</th><th>Key</th><th>Status</th><th>TTFB</th><th>Tokens</th><th>Mode / Lỗi</th></tr></thead>
            <tbody id="logsTbody"></tbody>
          </table>
        </div>
      </div>
    </div>

    <div id="tab-models" class="stack hidden">
      <div class="card">
        <div class="section-head">
          <div>
            <h2>🤖 Danh sách Models từ Upstream APIs</h2>
            <div id="modelsMeta" style="color:var(--muted);font-size:12px;margin-top:4px">Nhấn Fetch để quét trực tiếp endpoint /models</div>
          </div>
          <div class="row-actions">
            <select id="modelUpstreamFilter" onchange="renderModelsTable()"><option value="ALL">Tất cả Upstream</option></select>
            <input id="modelSearchInput" placeholder="Tìm model ID..." oninput="renderModelsTable()" style="min-width:200px">
            <button onclick="copyFilteredModelsJson()">📋 Copy JSON</button>
            <button id="btnFetchModels" class="primary" onclick="loadAdminModels(true)">⚡ Fetch Live Models</button>
          </div>
        </div>
        <div id="upstreamModelsCards" class="up-grid"></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th style="width:48px">#</th><th>Model ID</th><th>Display ID</th><th>Upstream</th><th>Nguồn</th><th>Thao tác</th></tr></thead>
            <tbody id="modelsTbody"><tr><td colspan="6" style="color:var(--muted)">Chưa tải dữ liệu...</td></tr></tbody>
          </table>
        </div>
      </div>
    </div>
  </main>
</div>

<div id="toast">Đã copy!</div>

<script>
let ADMIN_KEY = sessionStorage.getItem("gw_admin_key") || "";
let pollTimer = null;
let cachedModelsData = null;

function esc(s){ return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
function fmtNum(n){ return Number(n||0).toLocaleString("en-US"); }
function showToast(msg){ const el=document.getElementById("toast"); el.textContent=msg; el.classList.add("show"); clearTimeout(window.__t); window.__t=setTimeout(()=>el.classList.remove("show"),1800); }
function copyText(t,l){ navigator.clipboard.writeText(t).then(()=>showToast(l||("Đã copy: "+t))); }
function copyFromAttr(b){ copyText(b.dataset.copy||""); }

function switchTab(name) {
  document.getElementById("tab-overview").classList.toggle("hidden", name !== "overview");
  document.getElementById("tab-models").classList.toggle("hidden", name !== "models");
  document.getElementById("tabBtn-overview").classList.toggle("active", name === "overview");
  document.getElementById("tabBtn-models").classList.toggle("active", name === "models");
  if (name === "models" && !cachedModelsData) loadAdminModels(false);
}

async function apiFetch(path, opts = {}) {
  const headers = Object.assign({ "Authorization": "Bearer " + ADMIN_KEY, "Content-Type": "application/json" }, opts.headers || {});
  return fetch(path, Object.assign({}, opts, { headers }));
}

async function doLogin() {
  ADMIN_KEY = document.getElementById("adminKeyInput").value.trim();
  const ok = await loadState();
  if (ok) {
    sessionStorage.setItem("gw_admin_key", ADMIN_KEY);
    document.getElementById("loginBox").classList.add("hidden");
    document.getElementById("app").classList.remove("hidden");
    if (!pollTimer) pollTimer = setInterval(loadState, 5000);
  } else {
    document.getElementById("loginErr").textContent = "Sai Admin Key hoặc lỗi kết nối.";
  }
}

function logout() {
  sessionStorage.removeItem("gw_admin_key");
  ADMIN_KEY = "";
  if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  location.reload();
}

async function loadState() {
  try {
    const res = await apiFetch("/admin/api/state");
    if (!res.ok) return false;
    renderState(await res.json());
    return true;
  } catch { return false; }
}

async function loadAdminModels(forceRefresh) {
  const btn = document.getElementById("btnFetchModels");
  const tbody = document.getElementById("modelsTbody");
  btn.disabled = true; btn.textContent = "⏳ Đang fetch...";
  try {
    const res = await apiFetch("/admin/api/models" + (forceRefresh ? "?refresh=1" : ""));
    if (!res.ok) { tbody.innerHTML = '<tr><td colspan="6" style="color:var(--red)">HTTP ' + res.status + '</td></tr>'; return; }
    cachedModelsData = await res.json();
    document.getElementById("modelsCountBadge").textContent = cachedModelsData.totalModels || 0;
    document.getElementById("modelsMeta").textContent = "Tổng " + (cachedModelsData.totalModels || 0) + " models — " + new Date(cachedModelsData.fetchedAt || Date.now()).toLocaleTimeString("vi-VN");
    const sel = document.getElementById("modelUpstreamFilter");
    const prev = sel.value;
    sel.innerHTML = ['<option value="ALL">Tất cả (' + (cachedModelsData.totalModels || 0) + ')</option>']
      .concat((cachedModelsData.upstreams || []).map((u) => '<option value="' + esc(u.name) + '">' + esc(u.name) + ' (' + u.count + ')</option>'))
      .join("");
    if (Array.from(sel.options).some((o) => o.value === prev)) sel.value = prev;
    document.getElementById("upstreamModelsCards").innerHTML = (cachedModelsData.upstreams || []).map((u) => {
      const b = u.status === "live" ? '<span class="badge ok">LIVE</span>' : u.status === "fallback" ? '<span class="badge warn">STATIC</span>' : '<span class="badge err">ERROR</span>';
      return '<div class="up-card"><div style="display:flex;justify-content:space-between"><b>' + esc(u.name) + '</b>' + b + '</div><div class="mono" style="color:var(--muted);margin-top:4px">' + esc(u.apiType) + ' | ' + u.count + ' models | ' + (u.latencyMs||0) + 'ms</div>' + (u.error ? '<div style="color:#fca5a5;font-size:12px;margin-top:4px">' + esc(u.error) + '</div>' : '') + '</div>';
    }).join("");
    renderModelsTable();
  } finally { btn.disabled = false; btn.textContent = "⚡ Fetch Live Models"; }
}

function getFilteredModels() {
  if (!cachedModelsData) return [];
  const up = document.getElementById("modelUpstreamFilter").value;
  const q = document.getElementById("modelSearchInput").value.trim().toLowerCase();
  return (cachedModelsData.models || []).filter((m) => (up === "ALL" || m.upstream === up) && (!q || m.rawId.toLowerCase().includes(q) || m.displayId.toLowerCase().includes(q)));
}

function renderModelsTable() {
  const list = getFilteredModels();
  document.getElementById("modelsTbody").innerHTML = list.map((m, i) => '<tr><td class="mono">' + (i+1) + '</td><td class="mono"><b>' + esc(m.rawId) + '</b></td><td class="mono">' + esc(m.displayId) + '</td><td>' + esc(m.upstream) + '</td><td><span class="badge">' + esc(m.source) + '</span></td><td><button data-copy="' + esc(m.displayId) + '" onclick="copyFromAttr(this)">Copy ID</button></td></tr>').join("") || '<tr><td colspan="6" style="color:var(--muted)">Không có model</td></tr>';
}

function copyFilteredModelsJson() {
  const ids = Array.from(new Set(getFilteredModels().filter((m) => m.source !== "alias").map((m) => m.rawId)));
  if (ids.length) copyText(JSON.stringify(ids), "Đã copy " + ids.length + " models");
}

function renderState(d) {
  document.getElementById("verBadge").textContent = "v" + d.version;
  document.getElementById("storageBadge").textContent = d.storageMode;
  document.getElementById("rtOnlyChk").checked = Boolean(d.runtimeCookieOnly);
  const st = d.stats || {};
  const rate = st.requests ? ((st.success / st.requests) * 100).toFixed(1) : "100.0";
  document.getElementById("stReq").textContent = fmtNum(st.requests);
  document.getElementById("stRate").textContent = "Success: " + rate + "%";
  document.getElementById("stFailover").textContent = fmtNum(st.failovers);
  document.getElementById("stErr").textContent = "Errors: " + fmtNum(st.errors);
  document.getElementById("stTok").textContent = fmtNum((st.inputTokens||0) + (st.outputTokens||0));
  document.getElementById("stCache").textContent = "In: " + fmtNum(st.inputTokens) + " | Out: " + fmtNum(st.outputTokens) + " | Cache: " + fmtNum(st.cachedTokens);
  document.getElementById("stKv").textContent = "KV Cache: " + (d.kvEnabled ? "ON" : "OFF");

  document.getElementById("rcTbody").innerHTML = (d.runtimeCookies || []).map((c) => '<tr><td><b>' + esc(c.label) + '</b></td><td class="mono">' + esc(c.keyMask) + '</td><td class="mono">' + fmtNum(c.dailyUsed) + ' req</td><td>' + (c.enabled ? '<span class="badge ok">ACTIVE</span>' : '<span class="badge err">OFF</span>') + '</td><td class="row-actions"><button onclick="rcAction(\\'toggle\\',\\'' + esc(c.id) + '\\')">Bật/Tắt</button><button class="danger" onclick="rcAction(\\'delete\\',\\'' + esc(c.id) + '\\')">Xóa</button></td></tr>').join("") || '<tr><td colspan="5" style="color:var(--muted)">Chưa nạp Hot-Swap Cookie (đang dùng cookie trong Secret UPSTREAM_CONFIG)</td></tr>';

  let totalKeys = 0, healthyKeys = 0;
  const keyRows = [];
  for (const u of d.upstreams || []) {
    for (const k of u.keys || []) {
      totalKeys++;
      const rem = Math.max(0, Math.ceil((k.cooldownUntil - d.now) / 1000));
      let badge = '<span class="badge ok">HEALTHY</span>';
      if (rem > 0) badge = rem > 300 ? '<span class="badge err">COOLDOWN (' + Math.ceil(rem/60) + 'm)</span>' : '<span class="badge warn">WAIT (' + rem + 's)</span>';
      else healthyKeys++;
      const rpd = k.dailyCap ? (k.dailyUsed + ' / ' + k.dailyCap) : '-';
      keyRows.push('<tr><td><b>' + esc(k.upstream) + '</b></td><td class="mono">' + esc(k.keyMask) + '</td><td>' + badge + '</td><td class="mono">' + rpd + '</td><td class="mono">' + (k.ewmaTtfbMs ? k.ewmaTtfbMs + 'ms' : '-') + '</td><td class="mono">' + k.okCount + ' / ' + k.errCount + '</td><td style="color:var(--muted);max-width:240px;overflow:hidden;text-overflow:ellipsis">' + esc(k.lastError || '-') + '</td><td><button data-keyid="' + esc(k.keyId) + '" onclick="resetKey(this.dataset.keyid)">Unblock</button></td></tr>');
    }
  }
  document.getElementById("stKeys").textContent = healthyKeys + " / " + totalKeys + " sống";
  document.getElementById("keysTbody").innerHTML = keyRows.join("") || '<tr><td colspan="8" style="color:var(--muted)">Chưa có key</td></tr>';

  const vkRows = Object.entries(d.virtualKeys || {}).map(([tok, vk]) => '<tr><td><b>' + esc(vk.name) + '</b></td><td class="mono">' + esc(tok) + ' <button data-copy="' + esc(tok) + '" onclick="copyFromAttr(this)">Copy</button></td><td class="mono">' + (vk.rpm > 0 ? vk.rpm + '/phút' : '∞') + '</td><td>' + (vk.enabled ? '<span class="badge ok">ACTIVE</span>' : '<span class="badge err">OFF</span>') + '</td><td class="row-actions"><button data-act="toggle" data-tok="' + esc(tok) + '" onclick="vkAction(this.dataset.act,this.dataset.tok)">Bật/Tắt</button><button class="danger" data-act="delete" data-tok="' + esc(tok) + '" onclick="vkAction(this.dataset.act,this.dataset.tok)">Xóa</button></td></tr>');
  document.getElementById("vkTbody").innerHTML = vkRows.join("") || '<tr><td colspan="5" style="color:var(--muted)">Chưa có Virtual Key</td></tr>';

  document.getElementById("logsTbody").innerHTML = (d.logs || []).map((l) => {
    const b = l.status >= 200 && l.status < 300 && !l.error ? '<span class="badge ok">' + l.status + '</span>' : '<span class="badge err">' + l.status + '</span>';
    return '<tr><td class="mono">' + new Date(l.ts).toLocaleTimeString("vi-VN") + '</td><td>' + esc(l.client) + '</td><td class="mono">' + esc(l.model) + '</td><td>' + esc(l.upstream) + (l.failovers ? ' <span class="badge warn">+' + l.failovers + '</span>' : '') + '</td><td class="mono">' + esc(l.keyMask) + '</td><td>' + b + '</td><td class="mono">' + (l.ttfbMs||0) + 'ms</td><td class="mono">' + fmtNum(l.inputTokens) + '/' + fmtNum(l.outputTokens) + '</td><td style="color:var(--muted)">' + esc(l.error || l.mode) + '</td></tr>';
  }).join("") || '<tr><td colspan="9" style="color:var(--muted)">Chưa có request</td></tr>';
}

async function addRuntimeCookie() {
  const label = document.getElementById("rcLabel").value.trim();
  const cookie = document.getElementById("rcCookie").value.trim();
  if (!cookie) return showToast("Hãy dán chuỗi cookie!");
  const r = await apiFetch("/admin/api/runtime-cookies", { method: "POST", body: JSON.stringify({ action: "add", label, cookie }) });
  if (r.ok) { document.getElementById("rcLabel").value = ""; document.getElementById("rcCookie").value = ""; showToast("Đã nạp Cookie thành công!"); loadState(); }
  else showToast("Lỗi nạp cookie");
}
async function rcAction(action, id) { await apiFetch("/admin/api/runtime-cookies", { method: "POST", body: JSON.stringify({ action, id }) }); loadState(); }
async function toggleRuntimeOnly(only) { await apiFetch("/admin/api/runtime-cookies", { method: "POST", body: JSON.stringify({ action: "set_only", only }) }); loadState(); }
async function resetKey(keyId) { await apiFetch("/admin/api/reset-key", { method: "POST", body: JSON.stringify({ keyId }) }); showToast("Đã mở khóa & xóa cache"); loadState(); }
async function createVK() { const name = document.getElementById("vkName").value.trim() || "client"; const rpm = Number(document.getElementById("vkRpm").value || 0); await apiFetch("/admin/api/virtual-keys", { method: "POST", body: JSON.stringify({ action: "create", name, rpm }) }); document.getElementById("vkName").value = ""; loadState(); }
async function vkAction(action, token) { await apiFetch("/admin/api/virtual-keys", { method: "POST", body: JSON.stringify({ action, token }) }); loadState(); }
async function clearStats() { if (!confirm("Xóa toàn bộ logs/stats?")) return; await apiFetch("/admin/api/clear-stats", { method: "POST" }); loadState(); }

(async () => {
  if (await loadState()) {
    document.getElementById("loginBox").classList.add("hidden");
    document.getElementById("app").classList.remove("hidden");
    pollTimer = setInterval(loadState, 5000);
  }
})();
</script>
</body>
</html>`;
}

// ============================================================================
// GEMINI WEB ADAPTER + ANTI-BAN GUARD + CONVERSATION REUSE (DURABLE OBJECT)
// ============================================================================
const TOOL_OPEN_TAG = "<tool_call>";
const TOOL_CLOSE_TAG = "</tool_call>";

async function callGeminiWebUpstream({ env, upstream, keyEntry, model, chatPayload, sessionKey, signal }) {
  const antiBan = resolveGeminiAntiBan(upstream);
  const tools = (!upstream?.disableToolEmulation && Array.isArray(chatPayload?.tools) && chatPayload.tools.length > 0 && chatPayload?.tool_choice !== "none")
    ? chatPayload.tools
    : [];

  const payload = {
    keyId: keyEntry.keyId,
    cookieStr: keyEntry.apiKey || "",
    runtimeCookieId: keyEntry.runtimeCookieId || "",
    model,
    stream: Boolean(chatPayload?.stream),
    hasTools: tools.length > 0,
    sessionKey,
    chatPayload: {
      instructions: chatPayload?.instructions || "",
      messages: Array.isArray(chatPayload?.messages) ? chatPayload.messages : [],
      input: chatPayload?.input,
      tools,
      tool_choice: chatPayload?.tool_choice
    },
    modelHeader: upstream?.modelHeaders?.[model] || "",
    userAgent: upstream?.userAgent || GEMINI_WEB_DEFAULT_UA,
    hl: upstream?.hl || "vi",
    antiBan
  };

  const stub = getDOStub(env);
  if (stub) {
    return stub.fetch("https://do.internal/gemini-web/generate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal
    });
  }

  const fakeDO = {
    data: { geminiDaily: { date: getUtcDateKey(), counts: {} } },
    runtimeCookieSecrets: {},
    rotatedCookies: {},
    geminiSessions: new Map(),
    geminiBusyUntil: new Map(),
    geminiLastReqAt: new Map(),
    geminiRpmBuckets: new Map(),
    geminiThreads: new Map(),
    geminiAnswerCache: new Map(),
    flushIfNeeded: async () => {}
  };
  return handleGeminiWebInDO(fakeDO, payload);
}

function softThrottleResponse(reason) {
  return new Response(JSON.stringify({
    error: { message: `Gemini Web Anti-Ban Guard: ${reason}`, type: "rate_limit_error" }
  }), {
    status: 429,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "X-Gateway-Soft-Throttle": "1",
      "X-Gateway-Throttle-Reason": reason
    }
  });
}

function buildSyntheticChatResponse(text, reasoning, model, stream, cacheTag = "") {
  const created = Math.floor(Date.now() / 1000);
  const chatId = `chatcmpl_gweb_${Date.now()}`;
  const extraHeaders = cacheTag ? { "X-Gemini-Cache": cacheTag } : {};

  if (!stream) {
    const msg = { role: "assistant", content: text };
    if (reasoning) msg.reasoning_content = reasoning;
    return new Response(JSON.stringify({
      id: chatId,
      object: "chat.completion",
      created,
      model,
      choices: [{ index: 0, message: msg, finish_reason: "stop" }],
      usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 }
    }), {
      status: 200,
      headers: { "Content-Type": "application/json; charset=utf-8", ...extraHeaders }
    });
  }

  const encoder = new TextEncoder();
  const chunks = [];
  if (reasoning) {
    chunks.push(`data: ${JSON.stringify({ id: chatId, object: "chat.completion.chunk", created, model, choices: [{ index: 0, delta: { reasoning_content: reasoning }, finish_reason: null }] })}\n\n`);
  }
  chunks.push(`data: ${JSON.stringify({ id: chatId, object: "chat.completion.chunk", created, model, choices: [{ index: 0, delta: { content: text }, finish_reason: null }] })}\n\n`);
  chunks.push(`data: ${JSON.stringify({ id: chatId, object: "chat.completion.chunk", created, model, choices: [{ index: 0, delta: {}, finish_reason: "stop" }] })}\n\n`);
  chunks.push("data: [DONE]\n\n");

  return new Response(encoder.encode(chunks.join("")), {
    status: 200,
    headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache, no-transform", ...extraHeaders }
  });
}

function buildGeminiPromptAndContext(chatPayload, thread, maxPromptChars) {
  const tools = Array.isArray(chatPayload?.tools) ? chatPayload.tools : [];
  const msgs = Array.isArray(chatPayload?.messages)
    ? chatPayload.messages
    : Array.isArray(chatPayload?.input)
      ? chatPayload.input
      : typeof chatPayload?.input === "string"
        ? [{ role: "user", content: chatPayload.input }]
        : [];

  const sysParts = [];
  if (chatPayload?.instructions) sysParts.push(String(chatPayload.instructions));
  for (const m of msgs) {
    if (m && (m.role === "system" || m.role === "developer")) {
      const t = extractPlainText(m.content);
      if (t) sysParts.push(t);
    }
  }
  const fullSysText = sysParts.join("\n\n").trim();
  const systemHash = fnv1aHash(fullSysText).toString(16);

  const nonSysMsgs = msgs.filter((m) => m && m.role !== "system" && m.role !== "developer");
  const isSingleUserTurn = tools.length === 0 && nonSysMsgs.length === 1 && nonSysMsgs[0].role === "user";
  const singleUserText = isSingleUserTurn ? extractPlainText(nonSysMsgs[0].content).trim() : "";

  // Tái sử dụng thread [cid, rid, rcid] nếu lịch sử tăng thêm so với lượt trước
  const canReuse = Boolean(
    thread &&
    thread.cid &&
    thread.rid &&
    thread.rcid &&
    nonSysMsgs.length > thread.msgCount
  );

  if (canReuse && tools.length === 0) {
    const deltaMsgs = nonSysMsgs.slice(thread.msgCount);
    const deltaBlocks = [];

    // Nếu backend web thay đổi dữ liệu sản phẩm (RAG) trong system prompt giữa các lượt -> gửi kèm phần ngữ cảnh mới
    if (fullSysText && systemHash !== thread.systemHash) {
      deltaBlocks.push(`[Cập nhật ngữ cảnh & dữ liệu sản phẩm mới nhất]\n${fullSysText}`);
    }

    for (const m of deltaMsgs) {
      const t = extractPlainText(m.content);
      if (!t) continue;
      if (deltaMsgs.length === 1 && m.role === "user" && deltaBlocks.length === 0) {
        deltaBlocks.push(t);
      } else {
        deltaBlocks.push(`${m.role === "assistant" ? "[Assistant]" : "[User]"}\n${t}`);
      }
    }

    let deltaPrompt = deltaBlocks.join("\n\n").trim() || "Tiếp tục";
    if (deltaPrompt.length > maxPromptChars) {
      deltaPrompt = deltaPrompt.slice(-maxPromptChars);
    }
    return {
      prompt: deltaPrompt,
      contextTuple: [thread.cid, thread.rid, thread.rcid],
      nonSysCount: nonSysMsgs.length,
      systemHash,
      isSingleUserTurn,
      cacheKey: "",
      reused: true
    };
  }

  // Tạo hội thoại mới (lượt đầu hoặc phiên reset)
  let prompt = flattenChatMessagesToPrompt(chatPayload, tools);
  if (prompt.length > maxPromptChars) {
    prompt = prompt.slice(0, Math.floor(maxPromptChars * 0.45)) + "\n...[trimmed]...\n" + prompt.slice(-Math.floor(maxPromptChars * 0.5));
  }

  const cacheKey = isSingleUserTurn && singleUserText.length > 0 && singleUserText.length <= 400
    ? `${fnv1aHash(`${systemHash}|${singleUserText.toLowerCase()}`).toString(16)}`
    : "";

  return {
    prompt,
    contextTuple: ["", "", ""],
    nonSysCount: nonSysMsgs.length,
    systemHash,
    isSingleUserTurn,
    cacheKey,
    reused: false
  };
}

function buildGeminiHeaders(cookie, userAgent, hl, modelHeader = "", isPost = false) {
  const headers = {
    "User-Agent": userAgent || GEMINI_WEB_DEFAULT_UA,
    "Accept-Language": hl === "vi" ? "vi-VN,vi;q=0.9,en-US;q=0.8,en;q=0.7" : "en-US,en;q=0.9",
    "Cookie": cookie
  };
  if (isPost) {
    headers["Content-Type"] = "application/x-www-form-urlencoded;charset=UTF-8";
    headers["Origin"] = "https://gemini.google.com";
    headers["Referer"] = "https://gemini.google.com/app";
    headers["X-Same-Domain"] = "1";
    headers["Sec-Fetch-Dest"] = "empty";
    headers["Sec-Fetch-Mode"] = "cors";
    headers["Sec-Fetch-Site"] = "same-origin";
    if (modelHeader) headers["x-goog-ext-525001261-jspb"] = modelHeader;
  } else {
    headers["Accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
    headers["Sec-Fetch-Dest"] = "document";
    headers["Sec-Fetch-Mode"] = "navigate";
    headers["Sec-Fetch-Site"] = "none";
  }
  return headers;
}

async function getOrRefreshGeminiSession(doInstance, { keyId, baseCookie, userAgent, hl, sessionTtlMs, forceRefresh = false }) {
  const cached = doInstance.geminiSessions.get(keyId);
  if (!forceRefresh && cached && Date.now() < cached.expiresAt) {
    return cached;
  }

  // Ưu tiên cookie đã được Google xoay vòng trước đó trong DO Storage
  const activeCookie = cached?.cookie || doInstance.rotatedCookies[keyId] || baseCookie;
  const res = await fetch("https://gemini.google.com/app", {
    method: "GET",
    headers: buildGeminiHeaders(activeCookie, userAgent, hl, "", false),
    redirect: "follow"
  });

  const html = await res.text();
  const snlm0e = html.match(/"SNlM0e":"([^"]+)"/)?.[1] || "";
  const bl = html.match(/"cfb2h":"([^"]+)"/)?.[1] || "";
  const fsid = html.match(/"FdrFJe":"([^"]+)"/)?.[1] || "";

  if (!snlm0e) {
    return { error: `Không lấy được SNlM0e (HTTP ${res.status}) — Cookie hết hạn hoặc bị chặn` };
  }

  const setCookies = typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [];
  const mergedCookie = setCookies.length > 0 ? mergeCookieHeader(activeCookie, setCookies) : activeCookie;

  if (setCookies.length > 0) {
    doInstance.rotatedCookies[keyId] = mergedCookie;
    doInstance.cookiesDirty = true;
  }

  const session = {
    snlm0e,
    bl,
    fsid,
    cookie: mergedCookie,
    reqId: Math.floor(100000 + Math.random() * 800000),
    expiresAt: Date.now() + (sessionTtlMs || GEMINI_DEFAULT_ANTIBAN.sessionTtlMs)
  };
  doInstance.geminiSessions.set(keyId, session);
  return session;
}

async function handleGeminiWebInDO(doInstance, reqData) {
  const {
    keyId,
    cookieStr,
    runtimeCookieId,
    model,
    stream,
    hasTools,
    sessionKey,
    chatPayload,
    modelHeader,
    userAgent,
    hl,
    antiBan
  } = reqData;

  const cfg = { ...GEMINI_DEFAULT_ANTIBAN, ...(antiBan || {}) };
  const baseCookie = runtimeCookieId ? (doInstance.runtimeCookieSecrets[runtimeCookieId] || "") : cookieStr;
  if (!baseCookie) {
    return Response.json({ error: { message: "Cookie không tồn tại hoặc đã bị xóa", type: "gemini_web_auth_error" } }, { status: 401 });
  }

  const now = Date.now();
  const threadKey = `${keyId}:${sessionKey || "default"}`;
  const existingThread = cfg.reuseConversation ? doInstance.geminiThreads.get(threadKey) : null;
  const validThread = existingThread && (now - existingThread.updatedAt < cfg.threadTtlMs) ? existingThread : null;

  const built = buildGeminiPromptAndContext(chatPayload, validThread, cfg.maxPromptChars);

  // 1. Trả lời tức thì nếu khớp FAQ Answer Cache (0 lượt gọi Google)
  if (!hasTools && cfg.cacheTtlMs > 0 && built.cacheKey) {
    const fullCacheKey = `${model}:${built.cacheKey}`;
    const cachedAns = doInstance.geminiAnswerCache.get(fullCacheKey);
    if (cachedAns && cachedAns.expiresAt > now) {
      return buildSyntheticChatResponse(
        cachedAns.text,
        cfg.stripReasoning ? "" : cachedAns.reasoning,
        model,
        stream,
        "HIT"
      );
    }
  }

  // 2. Anti-Ban Guard: kiểm tra RPD (ngày)
  const today = getUtcDateKey();
  if (doInstance.data.geminiDaily.date !== today) {
    doInstance.data.geminiDaily = { date: today, counts: {} };
  }
  const dailyUsed = doInstance.data.geminiDaily.counts[keyId] || 0;
  if (cfg.maxRpdPerCookie > 0 && dailyUsed >= cfg.maxRpdPerCookie) {
    return softThrottleResponse(`Chạm trần an toàn ${cfg.maxRpdPerCookie} req/ngày`);
  }

  // 3. Anti-Ban Guard: kiểm tra RPM (phút)
  const cutoff = now - 60000;
  const recentTs = (doInstance.geminiRpmBuckets.get(keyId) || []).filter((t) => t > cutoff);
  if (cfg.maxRpmPerCookie > 0 && recentTs.length >= cfg.maxRpmPerCookie) {
    doInstance.geminiRpmBuckets.set(keyId, recentTs);
    return softThrottleResponse(`Chạm trần an toàn ${cfg.maxRpmPerCookie} req/phút`);
  }

  // 4. Anti-Ban Guard: Khóa đồng thời concurrency = 1 trên mỗi cookie -> nếu đang bận thì nhảy ngay cookie/fallback khác
  const busyUntil = doInstance.geminiBusyUntil.get(keyId) || 0;
  if (busyUntil > now) {
    return softThrottleResponse("Cookie đang bận phục vụ phiên khác (concurrency=1)");
  }

  // 5. Anti-Ban Guard: Giãn nhịp giống người thật (minIntervalMs + jitterMs)
  const lastAt = doInstance.geminiLastReqAt.get(keyId) || 0;
  const targetGap = cfg.minIntervalMs + Math.floor(Math.random() * Math.max(0, cfg.jitterMs));
  const waitMs = Math.max(0, (lastAt + targetGap) - now);
  if (waitMs > cfg.maxWaitMs) {
    return softThrottleResponse(`Đang giãn nhịp ${waitMs}ms > maxWaitMs`);
  }

  // Đặt khóa ngay trước khi sleep/fetch để chặn race condition
  doInstance.geminiBusyUntil.set(keyId, Date.now() + 70000);
  let releaseOwnershipToStream = false;

  try {
    if (waitMs > 0) {
      await sleep(waitMs);
    }

    // Ghi nhận lượt gọi vào bộ đếm RPM & RPD
    const fireTs = Date.now();
    doInstance.geminiLastReqAt.set(keyId, fireTs);
    recentTs.push(fireTs);
    doInstance.geminiRpmBuckets.set(keyId, recentTs);
    doInstance.data.geminiDaily.counts[keyId] = dailyUsed + 1;
    doInstance.dirty = true;

    let session = await getOrRefreshGeminiSession(doInstance, {
      keyId,
      baseCookie,
      userAgent,
      hl,
      sessionTtlMs: cfg.sessionTtlMs,
      forceRefresh: false
    });
    if (session.error) {
      return Response.json({ error: { message: session.error, type: "gemini_web_auth_error" } }, { status: 401 });
    }

    const sendGenerate = async (sess, promptStr, ctxTuple) => {
      sess.reqId += 100000;
      const qs = new URLSearchParams({ hl: hl || "vi", _reqid: String(sess.reqId), rt: "c" });
      if (sess.bl) qs.set("bl", sess.bl);
      if (sess.fsid) qs.set("f.sid", sess.fsid);

      const innerReq = JSON.stringify([[promptStr], null, ctxTuple]);
      const form = new URLSearchParams({ at: sess.snlm0e, "f.req": JSON.stringify([null, innerReq]) });

      return fetch(`https://gemini.google.com/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate?${qs}`, {
        method: "POST",
        headers: buildGeminiHeaders(sess.cookie, userAgent, hl, modelHeader, true),
        body: form.toString()
      });
    };

    let upRes = await sendGenerate(session, built.prompt, built.contextTuple);

    // Chỉ thử refresh SNlM0e đúng 1 lần nếu gặp HTTP 400 (thường do token phiên hết hạn), tuyệt đối KHÔNG chọc lặp lại khi 401/403/429
    if (upRes.status === 400) {
      session = await getOrRefreshGeminiSession(doInstance, {
        keyId,
        baseCookie,
        userAgent,
        hl,
        sessionTtlMs: cfg.sessionTtlMs,
        forceRefresh: true
      });
      if (session.error) {
        return Response.json({ error: { message: session.error, type: "gemini_web_auth_error" } }, { status: 401 });
      }
      upRes = await sendGenerate(session, built.prompt, built.contextTuple);
    }

    const newSetCookies = typeof upRes.headers.getSetCookie === "function" ? upRes.headers.getSetCookie() : [];
    if (newSetCookies.length > 0) {
      session.cookie = mergeCookieHeader(session.cookie, newSetCookies);
      doInstance.rotatedCookies[keyId] = session.cookie;
      doInstance.cookiesDirty = true;
    }

    await doInstance.flushIfNeeded(false);

    if (!upRes.ok || !upRes.body) {
      if (built.reused) doInstance.geminiThreads.delete(threadKey);
      const errText = await upRes.text().then((t) => t.slice(0, 200)).catch(() => "");
      return Response.json({
        error: { message: `Gemini Web HTTP ${upRes.status}: ${errText}`, type: "gemini_web_upstream_error" }
      }, { status: upRes.status >= 400 ? upRes.status : 502 });
    }

    const saveThreadAndCache = (text, reasoning, cid, rid, rcid) => {
      if (cfg.reuseConversation && cid && rid && rcid) {
        doInstance.geminiThreads.set(threadKey, {
          cid,
          rid,
          rcid,
          msgCount: built.nonSysCount + 1, // +1 cho tin nhắn assistant vừa trả về
          systemHash: built.systemHash,
          updatedAt: Date.now()
        });
        if (doInstance.geminiThreads.size > 300) {
          const oldestKey = doInstance.geminiThreads.keys().next().value;
          if (oldestKey) doInstance.geminiThreads.delete(oldestKey);
        }
      }
      if (!hasTools && cfg.cacheTtlMs > 0 && built.cacheKey && text && text.length >= 2) {
        const fullCacheKey = `${model}:${built.cacheKey}`;
        doInstance.geminiAnswerCache.set(fullCacheKey, {
          text,
          reasoning: reasoning || "",
          expiresAt: Date.now() + cfg.cacheTtlMs
        });
        if (doInstance.geminiAnswerCache.size > 100) {
          const oldest = doInstance.geminiAnswerCache.keys().next().value;
          if (oldest) doInstance.geminiAnswerCache.delete(oldest);
        }
      }
    };

    // Non-streaming
    if (!stream) {
      const rawText = await upRes.text();
      const parsedBody = parseGeminiWebFullBody(rawText);
      if (parsedBody.error) {
        if (built.reused) doInstance.geminiThreads.delete(threadKey);
        return Response.json({ error: { message: parsedBody.error, type: "gemini_web_parse_error" } }, { status: 502 });
      }

      let finalContent = parsedBody.text;
      let toolCalls = [];
      if (hasTools) {
        const parsedTools = extractToolCallsFromFullText(parsedBody.text);
        finalContent = parsedTools.content;
        toolCalls = parsedTools.toolCalls;
      }

      saveThreadAndCache(finalContent, parsedBody.reasoning, parsedBody.cid, parsedBody.rid, parsedBody.rcid);

      const msg = { role: "assistant", content: finalContent || (toolCalls.length > 0 ? null : "") };
      if (!cfg.stripReasoning && parsedBody.reasoning) msg.reasoning_content = parsedBody.reasoning;
      if (toolCalls.length > 0) msg.tool_calls = toolCalls;

      return Response.json({
        id: `chatcmpl_gweb_${Date.now()}`,
        object: "chat.completion",
        created: Math.floor(Date.now() / 1000),
        model,
        choices: [{ index: 0, message: msg, finish_reason: toolCalls.length > 0 ? "tool_calls" : "stop" }],
        usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 }
      }, {
        headers: { "X-Gemini-Cache": built.reused ? "THREAD-REUSE" : "MISS" }
      });
    }

    // Streaming -> OpenAI Chat Completions SSE
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();
    const reader = upRes.body.getReader();
    const chatId = `chatcmpl_gweb_${Date.now()}`;
    const created = Math.floor(Date.now() / 1000);
    releaseOwnershipToStream = true;

    const sseStream = new ReadableStream({
      async start(controller) {
        let buffer = "";
        let lastText = "";
        let lastReasoning = "";
        let lastCid = "";
        let lastRid = "";
        let lastRcid = "";
        let emittedAny = false;
        let pendingText = "";
        let inToolCall = false;
        let toolCallIndex = 0;

        const sendDelta = (delta, finishReason = null) => {
          const chunk = { id: chatId, object: "chat.completion.chunk", created, model, choices: [{ index: 0, delta, finish_reason: finishReason }] };
          controller.enqueue(encoder.encode(`data: ${JSON.stringify(chunk)}\n\n`));
        };

        const emitToolCall = (parsedTool) => {
          const idx = toolCallIndex++;
          emittedAny = true;
          sendDelta({
            tool_calls: [{ index: idx, id: `call_gweb_${Date.now()}_${idx}`, type: "function", function: { name: parsedTool.name, arguments: parsedTool.arguments } }]
          });
        };

        const drainToolAwareBuffer = (isEOF = false) => {
          if (!hasTools) {
            if (pendingText) {
              emittedAny = true;
              sendDelta({ content: pendingText });
              pendingText = "";
            }
            return;
          }
          while (pendingText.length > 0) {
            if (!inToolCall) {
              const openIdx = pendingText.indexOf(TOOL_OPEN_TAG);
              if (openIdx !== -1) {
                const before = pendingText.slice(0, openIdx);
                if (before) { emittedAny = true; sendDelta({ content: before }); }
                pendingText = pendingText.slice(openIdx + TOOL_OPEN_TAG.length);
                inToolCall = true;
                continue;
              }
              if (isEOF) {
                if (pendingText.trim() || toolCallIndex === 0) { emittedAny = true; sendDelta({ content: pendingText }); }
                pendingText = "";
                break;
              }
              const holdLen = getPartialTagSuffixLength(pendingText, TOOL_OPEN_TAG);
              const safeLen = pendingText.length - holdLen;
              if (safeLen > 0) {
                emittedAny = true;
                sendDelta({ content: pendingText.slice(0, safeLen) });
                pendingText = pendingText.slice(safeLen);
              }
              break;
            } else {
              const closeIdx = pendingText.indexOf(TOOL_CLOSE_TAG);
              if (closeIdx !== -1) {
                const inside = pendingText.slice(0, closeIdx);
                pendingText = pendingText.slice(closeIdx + TOOL_CLOSE_TAG.length);
                inToolCall = false;
                const parsed = parseSingleToolCallPayload(inside);
                if (parsed) emitToolCall(parsed);
                else { emittedAny = true; sendDelta({ content: `${TOOL_OPEN_TAG}${inside}${TOOL_CLOSE_TAG}` }); }
                continue;
              }
              if (isEOF) {
                const parsed = parseSingleToolCallPayload(pendingText);
                if (parsed) emitToolCall(parsed);
                else if (pendingText) { emittedAny = true; sendDelta({ content: `${TOOL_OPEN_TAG}${pendingText}` }); }
                pendingText = "";
                inToolCall = false;
                break;
              }
              break;
            }
          }
        };

        const processLine = (line) => {
          const extracted = extractTextFromGeminiLine(line);
          if (!extracted) return;
          if (extracted.cid) lastCid = extracted.cid;
          if (extracted.rid) lastRid = extracted.rid;
          if (extracted.rcid) lastRcid = extracted.rcid;

          if (!cfg.stripReasoning && extracted.reasoning && extracted.reasoning.length > lastReasoning.length) {
            const rDelta = extracted.reasoning.startsWith(lastReasoning)
              ? extracted.reasoning.slice(lastReasoning.length)
              : extracted.reasoning;
            lastReasoning = extracted.reasoning;
            if (rDelta) {
              emittedAny = true;
              sendDelta({ reasoning_content: rDelta });
            }
          }

          if (extracted.text && extracted.text.length > lastText.length) {
            const tDelta = extracted.text.startsWith(lastText)
              ? extracted.text.slice(lastText.length)
              : extracted.text;
            lastText = extracted.text;
            if (tDelta) {
              pendingText += tDelta;
              drainToolAwareBuffer(false);
            }
          }
        };

        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            const lines = buffer.split("\n");
            buffer = lines.pop() || "";
            for (const line of lines) processLine(line);
          }
          if (buffer.trim()) processLine(buffer);
          drainToolAwareBuffer(true);

          if (!emittedAny) {
            if (built.reused) doInstance.geminiThreads.delete(threadKey);
            controller.enqueue(encoder.encode(`data: ${JSON.stringify({ error: { message: "Gemini Web không trả về nội dung (cookie hết hạn hoặc bị chặn)" } })}\n\n`));
          } else {
            saveThreadAndCache(lastText, lastReasoning, lastCid, lastRid, lastRcid);
            sendDelta({}, toolCallIndex > 0 ? "tool_calls" : "stop");
            controller.enqueue(encoder.encode("data: [DONE]\n\n"));
          }
        } catch (err) {
          controller.enqueue(encoder.encode(`data: ${JSON.stringify({ error: { message: err?.message || "Gemini Web stream error" } })}\n\n`));
        } finally {
          doInstance.geminiBusyUntil.delete(keyId);
          controller.close();
        }
      },
      async cancel() {
        doInstance.geminiBusyUntil.delete(keyId);
        await reader.cancel().catch(() => {});
      }
    });

    return new Response(sseStream, {
      status: 200,
      headers: {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache, no-transform",
        "X-Gemini-Cache": built.reused ? "THREAD-REUSE" : "MISS"
      }
    });
  } finally {
    if (!releaseOwnershipToStream) {
      doInstance.geminiBusyUntil.delete(keyId);
    }
  }
}

function normalizeToolsForBridge(tools) {
  return (tools || []).map((t) => {
    const fn = t?.type === "function" && t.function ? t.function : t;
    return {
      name: fn?.name || "",
      description: String(fn?.description || "").slice(0, 400),
      parameters: fn?.parameters || fn?.input_schema || { type: "object", properties: {} }
    };
  }).filter((t) => t.name);
}

function buildToolSystemInstruction(normalizedTools, toolChoice) {
  if (!normalizedTools || normalizedTools.length === 0) return "";
  let choiceRule = "";
  if (toolChoice === "required") choiceRule = "\n- You MUST output at least one <tool_call> tag in this turn.";
  else if (typeof toolChoice === "object" && (toolChoice?.function?.name || toolChoice?.name)) {
    choiceRule = `\n- You MUST output a <tool_call> tag for "${toolChoice.function?.name || toolChoice.name}" in this turn.`;
  }
  return [
    "### CLIENT TOOL HARNESS PROTOCOL",
    "Client tools schema:",
    JSON.stringify(normalizedTools),
    `- Output ONLY valid JSON inside XML tags to call a tool: ${TOOL_OPEN_TAG}{"name":"TOOL_NAME","arguments":{...}}${TOOL_CLOSE_TAG}`,
    `- Stop immediately after emitting ${TOOL_OPEN_TAG} and wait for <tool_result>.${choiceRule}`
  ].join("\n");
}

function flattenChatMessagesToPrompt(chat, tools = []) {
  const sysParts = [];
  if (chat?.instructions) sysParts.push(String(chat.instructions));

  const msgs = Array.isArray(chat?.messages)
    ? chat.messages
    : Array.isArray(chat?.input)
      ? chat.input
      : typeof chat?.input === "string"
        ? [{ role: "user", content: chat.input }]
        : [];

  const convParts = [];
  for (const m of msgs) {
    if (!m) continue;
    if (m.role === "system" || m.role === "developer") {
      const text = extractPlainText(m.content);
      if (text) sysParts.push(text);
      continue;
    }
    if (m.role === "tool" || m.type === "function_call_output") {
      const outText = typeof (m.content ?? m.output) === "string" ? (m.content ?? m.output) : JSON.stringify(m.content ?? m.output ?? "");
      convParts.push(`<tool_result>\n${outText.slice(0, 12000)}\n</tool_result>`);
      continue;
    }
    if (m.role === "assistant") {
      const chunks = [];
      const text = extractPlainText(m.content);
      if (text) chunks.push(text);
      if (Array.isArray(m.tool_calls)) {
        for (const tc of m.tool_calls) {
          let parsedArgs = {};
          const rawArgs = tc?.function?.arguments ?? tc?.arguments ?? "{}";
          try { parsedArgs = typeof rawArgs === "string" ? JSON.parse(rawArgs || "{}") : (rawArgs || {}); } catch { parsedArgs = rawArgs; }
          chunks.push(`${TOOL_OPEN_TAG}${JSON.stringify({ name: tc?.function?.name || tc?.name || "", arguments: parsedArgs })}${TOOL_CLOSE_TAG}`);
        }
      }
      if (chunks.length > 0) convParts.push(`[Assistant]\n${chunks.join("\n")}`);
      continue;
    }
    const userText = extractPlainText(m.content);
    if (userText) convParts.push(`[User]\n${userText}`);
  }

  const normalizedTools = normalizeToolsForBridge(tools);
  if (sysParts.length === 0 && normalizedTools.length === 0 && convParts.length === 1 && msgs.length === 1 && (msgs[0].role === "user" || !msgs[0].role)) {
    return extractPlainText(msgs[0].content);
  }

  const finalBlocks = [];
  if (sysParts.length > 0) finalBlocks.push(`[Hướng dẫn hệ thống & Dữ liệu]\n${sysParts.join("\n\n")}`);
  if (normalizedTools.length > 0) {
    const guide = buildToolSystemInstruction(normalizedTools, chat?.tool_choice);
    if (guide) finalBlocks.push(guide);
  }
  finalBlocks.push(...convParts);
  return finalBlocks.join("\n\n") || "Xin chào";
}

function parseSingleToolCallPayload(rawInsideTag) {
  let cleaned = String(rawInsideTag || "").trim().replace(/^```(?:json|xml)?\s*/i, "").replace(/\s*```$/i, "").trim();
  if (!cleaned) return null;
  const tryParse = (str) => {
    try {
      const obj = JSON.parse(str);
      const name = obj?.name || obj?.function?.name || "";
      if (!name || typeof name !== "string") return null;
      const rawArgs = obj.arguments ?? obj.args ?? obj.parameters ?? obj?.function?.arguments ?? {};
      return { name: name.trim(), arguments: typeof rawArgs === "string" ? rawArgs : JSON.stringify(rawArgs ?? {}) };
    } catch { return null; }
  };
  const direct = tryParse(cleaned);
  if (direct) return direct;
  const f = cleaned.indexOf("{");
  const l = cleaned.lastIndexOf("}");
  return (f >= 0 && l > f) ? tryParse(cleaned.slice(f, l + 1)) : null;
}

function extractToolCallsFromFullText(fullText) {
  const text = String(fullText || "");
  const toolCalls = [];
  const regex = /<tool_call>([\s\S]*?)<\/tool_call>/gi;
  let lastIdx = 0;
  const visibleParts = [];
  let match;
  while ((match = regex.exec(text)) !== null) {
    visibleParts.push(text.slice(lastIdx, match.index));
    const parsed = parseSingleToolCallPayload(match[1]);
    if (parsed) {
      toolCalls.push({ id: `call_gweb_${Date.now()}_${toolCalls.length}`, type: "function", function: { name: parsed.name, arguments: parsed.arguments } });
    } else {
      visibleParts.push(match[0]);
    }
    lastIdx = regex.lastIndex;
  }
  visibleParts.push(text.slice(lastIdx));
  return { content: visibleParts.join("").trim(), toolCalls };
}

function getPartialTagSuffixLength(str, tag) {
  const maxLen = Math.min(str.length, tag.length - 1);
  for (let len = maxLen; len >= 1; len--) {
    if (str.endsWith(tag.slice(0, len))) return len;
  }
  return 0;
}

function mergeCookieHeader(baseCookie, setCookieList) {
  const map = new Map();
  for (const pair of String(baseCookie || "").split(";")) {
    const idx = pair.indexOf("=");
    if (idx > 0) map.set(pair.slice(0, idx).trim(), pair.slice(idx + 1).trim());
  }
  for (const sc of setCookieList || []) {
    const firstPart = String(sc).split(";")[0];
    const idx = firstPart.indexOf("=");
    if (idx > 0) {
      const k = firstPart.slice(0, idx).trim();
      const v = firstPart.slice(idx + 1).trim();
      if (v && v !== '""') map.set(k, v);
    }
  }
  return Array.from(map.entries()).map(([k, v]) => `${k}=${v}`).join("; ");
}

function extractNestedStrings(node, out = []) {
  if (typeof node === "string") {
    if (node.trim()) out.push(node);
    return out;
  }
  if (Array.isArray(node)) {
    for (const item of node) extractNestedStrings(item, out);
  }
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
        const inner = JSON.parse(item[2]);
        const cid = typeof inner?.[1]?.[0] === "string" ? inner[1][0] : "";
        const rid = typeof inner?.[1]?.[1] === "string" ? inner[1][1] : "";
        const candidate = inner?.[4]?.[0];
        if (!candidate) continue;
        const rcid = typeof candidate?.[0] === "string" ? candidate[0] : "";
        const text = typeof candidate?.[1]?.[0] === "string" ? candidate[1][0] : "";
        let reasoning = "";
        if (candidate?.[37]) {
          reasoning = typeof candidate[37]?.[0]?.[0] === "string"
            ? candidate[37][0][0]
            : extractNestedStrings(candidate[37]).join("\n\n");
        }
        if (text || reasoning || cid) return { text, reasoning, cid, rid, rcid };
      }
    }
  } catch {}
  return null;
}

function parseGeminiWebFullBody(rawText) {
  let finalText = "";
  let finalReasoning = "";
  let cid = "";
  let rid = "";
  let rcid = "";
  for (const line of String(rawText || "").split("\n")) {
    const extracted = extractTextFromGeminiLine(line);
    if (!extracted) continue;
    if (extracted.cid) cid = extracted.cid;
    if (extracted.rid) rid = extracted.rid;
    if (extracted.rcid) rcid = extracted.rcid;
    if (extracted.text && extracted.text.length >= finalText.length) finalText = extracted.text;
    if (extracted.reasoning && extracted.reasoning.length >= finalReasoning.length) finalReasoning = extracted.reasoning;
  }
  if (!finalText && !finalReasoning) {
    return { text: "", reasoning: "", cid: "", rid: "", rcid: "", error: "Không trích xuất được nội dung từ Gemini Web (cookie hết hạn hoặc bị chặn)" };
  }
  return { text: finalText, reasoning: finalReasoning, cid, rid, rcid, error: "" };
}

// ============================================================================
// UTILITY HELPERS
// ============================================================================
function extractResponsesUsage(resp) {
  const u = resp?.usage || {};
  return { inputTokens: u.input_tokens || 0, outputTokens: u.output_tokens || 0, cachedTokens: u.input_tokens_details?.cached_tokens || 0 };
}

function extractChatUsage(chat) {
  const u = chat?.usage || {};
  return { inputTokens: u.prompt_tokens || 0, outputTokens: u.completion_tokens || 0, cachedTokens: u.prompt_tokens_details?.cached_tokens || 0 };
}

function extractAnyUsage(obj) {
  if (!obj || typeof obj !== "object") return null;
  if (obj.response?.usage) return extractResponsesUsage(obj.response);
  const u = obj.usage || obj.message?.usage;
  if (!u) return null;
  return {
    inputTokens: u.input_tokens ?? u.prompt_tokens ?? 0,
    outputTokens: u.output_tokens ?? u.completion_tokens ?? 0,
    cachedTokens: u.cache_read_input_tokens ?? u.input_tokens_details?.cached_tokens ?? u.prompt_tokens_details?.cached_tokens ?? 0
  };
}

async function readWithTimeout(reader, timeoutMs) {
  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`Stream idle timeout (${timeoutMs}ms)`)), timeoutMs);
  });
  try { return await Promise.race([reader.read(), timeoutPromise]); }
  finally { clearTimeout(timer); }
}

async function fetchWithTimeout(url, options, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error("Request timeout")), timeoutMs);
  try { return await fetch(url, { ...options, signal: controller.signal }); }
  finally { clearTimeout(timer); }
}

function normalizeSubPath(pathname) {
  let p = pathname || "/";
  if (p.startsWith("/api/")) p = p.slice(4);
  if (p.startsWith("/v1/")) p = p.slice(3);
  if (p.startsWith("/")) p = p.slice(1);
  return p.replace(/\/+$/, "");
}

function parseUpstreamConfig(envConfig) {
  if (!envConfig) return { error: "Chưa cấu hình biến UPSTREAM_CONFIG ngoài Cloudflare Dashboard!" };
  try {
    const parsed = JSON.parse(String(envConfig).replace(/[\u201C\u201D]/g, '"').trim());
    if (!Array.isArray(parsed) || parsed.length === 0) return { error: "UPSTREAM_CONFIG phải là mảng JSON không rỗng!" };
    return { data: parsed };
  } catch {
    return { error: "Lỗi cú pháp JSON trong biến UPSTREAM_CONFIG!" };
  }
}

function fallbackStaticModels(upstream, totalUpstreams) {
  if (!Array.isArray(upstream.models) || upstream.models.length === 0) return [];
  return upstream.models.map((id) => ({
    id: totalUpstreams > 1 ? `${id} (${upstream.name})` : id,
    object: "model",
    owned_by: upstream.name
  }));
}

function buildCleanHeaders(incomingHeaders, apiKey, hasBody = true, upstream = null) {
  const headers = new Headers();
  const skip = new Set([
    "host", "authorization", "x-api-key", "anthropic-api-key",
    "cf-connecting-ip", "cf-ipcountry", "cf-ray", "cf-visitor", "cf-ew-via", "cdn-loop",
    "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-real-ip",
    "content-length", "accept-encoding", "connection"
  ]);
  for (const [key, value] of incomingHeaders.entries()) {
    if (!skip.has(key.toLowerCase())) headers.set(key, value);
  }

  const ua = headers.get("User-Agent") || "";
  if (!ALLOWED_CLIENT_UA_REGEX.test(ua)) {
    headers.set("User-Agent", CONFIG.DEFAULT_CODEX_UA);
    if (!headers.has("originator")) headers.set("originator", CONFIG.DEFAULT_ORIGINATOR);
  }

  if (resolveApiType(upstream) === "anthropic") {
    headers.set("x-api-key", apiKey);
    if (!headers.has("anthropic-version")) headers.set("anthropic-version", "2023-06-01");
  } else {
    headers.set("Authorization", `Bearer ${apiKey}`);
  }

  if (upstream?.headers && typeof upstream.headers === "object") {
    for (const [k, v] of Object.entries(upstream.headers)) headers.set(k, String(v));
  }

  headers.set("Accept-Encoding", "identity");
  if (hasBody && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  return headers;
}

function passthroughResponse(response, isEventStream, extraHeaders = {}) {
  const outHeaders = new Headers(response.headers);
  applyCors(outHeaders);
  for (const [k, v] of Object.entries(extraHeaders)) outHeaders.set(k, v);
  if (isEventStream) {
    outHeaders.set("Cache-Control", "no-cache, no-transform");
    outHeaders.set("Connection", "keep-alive");
  }
  return new Response(response.body, { status: response.status, headers: outHeaders });
}

function applyCors(headers) {
  for (const [k, v] of Object.entries(CORS_HEADERS)) headers.set(k, v);
}

function jsonResponse(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS, ...extraHeaders }
  });
}

function extractClientApiKey(request) {
  const auth = request.headers.get("authorization") || "";
  if (/^bearer\s+/i.test(auth)) return auth.replace(/^bearer\s+/i, "").trim();
  const xKey = request.headers.get("x-api-key") || request.headers.get("anthropic-api-key");
  return xKey ? xKey.trim() : "";
}

function extractPlainText(content) {
  if (content === null || content === undefined) return "";
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content
      .map((c) => typeof c === "string" ? c : (c?.text ?? (typeof c?.content === "string" ? c.content : "")))
      .filter(Boolean)
      .join("\n");
  }
  return String(content);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
