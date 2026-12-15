const json = (data, status = 200, extraHeaders = {}) =>
  new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "x-frame-options": "DENY",
      "permissions-policy": "camera=(), microphone=(), geolocation=()",
      ...extraHeaders
    }
  });

async function checkDatabase(env) {
  if (!env.DB) return "not_bound";
  try {
    await env.DB.prepare("SELECT 1 AS ok").first();
    return "connected";
  } catch {
    return "connection_failed";
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const method = request.method.toUpperCase();

    if (method === "GET" && url.pathname === "/") {
      return json({
        service: "Reverb Daily Media Identity",
        status: "foundation",
        issuer: env.ISSUER_URL || url.origin,
        environment: env.ENVIRONMENT || "development",
        authentication: "not_yet_enabled"
      });
    }

    if (method === "GET" && url.pathname === "/health") {
      const database = await checkDatabase(env);
      const healthy = database === "connected";
      return json({
        service: "reverb-identity",
        status: healthy ? "ok" : "degraded",
        database,
        email: env.RESEND_API_KEY ? "configured" : "not_configured"
      }, healthy ? 200 : 503);
    }

    if (method === "GET" && url.pathname === "/robots.txt") {
      return new Response("User-agent: *\nDisallow: /\n", {
        headers: { "content-type": "text/plain; charset=utf-8" }
      });
    }

    return json({ error: "not_found" }, 404);
  }
};
