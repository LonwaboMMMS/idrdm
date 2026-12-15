import { sendEmail } from "./email.js";

const json = (data, status = 200) =>
  new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store"
    }
  });

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/") {
      return json({
        service: "Reverb Daily Media Identity",
        status: "initializing",
        issuer: env.ISSUER_URL || url.origin,
        environment: env.ENVIRONMENT || "development"
      });
    }

    if (request.method === "GET" && url.pathname === "/health") {
      if (!env.DB) {
        return json({
          service: "reverb-identity",
          status: "database_not_configured",
          database: "not_bound",
          email: env.RESEND_API_KEY ? "configured" : "not_configured"
        }, 503);
      }

      try {
        await env.DB.prepare("SELECT 1 AS ok").first();
        return json({
          service: "reverb-identity",
          status: "ok",
          database: "connected",
          email: env.RESEND_API_KEY ? "configured" : "not_configured",
          email_from: "no-reply@mail.reverbdailymedia.co.za"
        });
      } catch {
        return json({
          service: "reverb-identity",
          status: "database_connection_failed",
          database: "unavailable",
          email: env.RESEND_API_KEY ? "configured" : "not_configured"
        }, 503);
      }
    }

    return json({ error: "not_found" }, 404);
  }
};
