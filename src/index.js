import { sendEmail } from "./email.js";

const json = (data, status = 200) =>
  new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store"
    }
  });

async function checkResend(env) {
  if (!env.RESEND_API_KEY) {
    return {
      configured: false,
      authenticated: false,
      message: "RESEND_API_KEY is not available to this Worker deployment."
    };
  }

  try {
    const response = await fetch("https://api.resend.com/domains", {
      method: "GET",
      headers: {
        "Authorization": `Bearer ${env.RESEND_API_KEY}`,
        "Content-Type": "application/json"
      }
    });

    const body = await response.json().catch(() => ({}));

    if (!response.ok) {
      return {
        configured: true,
        authenticated: false,
        resend_status: response.status,
        message: body.message || body.name || "Resend rejected the API key."
      };
    }

    return {
      configured: true,
      authenticated: true,
      message: "Resend API key accepted."
    };
  } catch {
    return {
      configured: true,
      authenticated: false,
      message: "Could not reach the Resend API from this Worker."
    };
  }
}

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

    if (request.method === "POST" && url.pathname === "/test-email") {
      if (!env.EMAIL_TEST_TOKEN || request.headers.get("authorization") !== `Bearer ${env.EMAIL_TEST_TOKEN}`) {
        return json({ error: "unauthorized" }, 401);
      }

      try {
        const result = await sendEmail(env, {
          to: "lonwabommms@gmail.com",
          subject: "Reverb Identity email test",
          text: "This is a test email from the Reverb Daily Media Identity service. Resend sending is working."
        });
        return json({ status: "sent", recipient: "lonwabommms@gmail.com", resend_id: result.id });
      } catch (error) {
        return json({ status: "failed", message: error.message }, 502);
      }
    }

    if (request.method === "GET" && url.pathname === "/health") {
      let database = "unavailable";
      try {
        if (env.DB) {
          await env.DB.prepare("SELECT 1 AS ok").first();
          database = "connected";
        } else {
          database = "not_bound";
        }
      } catch {
        database = "connection_failed";
      }

      const email = await checkResend(env);
      const healthy = database === "connected";

      return json({
        service: "reverb-identity",
        status: healthy ? "ok" : "degraded",
        database,
        email: email.configured ? (email.authenticated ? "authenticated" : "configured_but_not_authenticated") : "not_configured",
        email_check: email,
        available_bindings: Object.keys(env).sort()
      }, healthy ? 200 : 503);
    }

    return json({ error: "not_found" }, 404);
  }
};
