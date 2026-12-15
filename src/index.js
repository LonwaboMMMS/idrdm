import { sendEmail } from "./email.js";

const json = (data, status = 200) =>
  new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store"
    }
  });

const page = (message = "") => new Response(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Reverb Identity — Email test</title>
  <style>
    *{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#171717;color:#f5f5f5;font:16px Arial,sans-serif}
    main{width:min(100%,440px);padding:28px;border:1px solid #383838;border-radius:16px;background:#222}
    h1{font-size:23px;margin:0 0 10px}p{color:#c8c8c8;line-height:1.5}
    label{display:block;margin:22px 0 8px}input{width:100%;padding:13px;border:1px solid #555;border-radius:8px;background:#111;color:white;font-size:16px}
    button{width:100%;margin-top:14px;padding:13px;border:0;border-radius:8px;background:#ff7400;color:#171717;font-weight:700;font-size:16px;cursor:pointer}
    .message{padding:12px;border-radius:8px;background:#303030;overflow-wrap:anywhere}
    small{display:block;margin-top:18px;color:#999}
  </style>
</head>
<body><main>
  <h1>Reverb Identity email test</h1>
  <p>This sends one test email to <strong>lonwabommms@gmail.com</strong>.</p>
  ${message ? `<p class="message" role="status">${message}</p>` : ""}
  <form method="post" action="/test-email">
    <label for="token">EMAIL_TEST_TOKEN</label>
    <input id="token" name="token" type="password" autocomplete="off" required>
    <button type="submit">Send test email</button>
  </form>
  <small>Temporary diagnostic page. Do not share your test token.</small>
</main></body></html>`, {
  headers: {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer"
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

    if (request.method === "GET" && url.pathname === "/test-email") {
      return page();
    }

    if (request.method === "POST" && url.pathname === "/test-email") {
      let submittedToken = "";
      try {
        const form = await request.formData();
        submittedToken = String(form.get("token") || "");
      } catch {
        return page("Could not read the submitted form. Please try again.");
      }

      if (!env.EMAIL_TEST_TOKEN || submittedToken !== env.EMAIL_TEST_TOKEN) {
        return page("The test token was not accepted. Check the secret saved in Cloudflare and try again.");
      }

      try {
        const result = await sendEmail(env, {
          to: "lonwabommms@gmail.com",
          subject: "Reverb Identity email test",
          text: "This is a test email from the Reverb Daily Media Identity service. Resend sending is working."
        });
        return page(`Resend accepted the email. Message ID: ${String(result.id || "not returned")}. Check your inbox and spam folder.`);
      } catch (error) {
        return page(`Email sending failed: ${String(error.message || "Unknown error")}`);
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

      const healthy = database === "connected";
      return json({
        service: "reverb-identity",
        status: healthy ? "ok" : "degraded",
        database,
        email: env.RESEND_API_KEY ? "configured" : "not_configured",
        available_bindings: Object.keys(env).sort()
      }, healthy ? 200 : 503);
    }

    return json({ error: "not_found" }, 404);
  }
};
