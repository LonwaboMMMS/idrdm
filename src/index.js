import { sendEmail } from "./email.js";
import { handleOAuth } from "./oauth.js";

const PASSWORD_ITERATIONS = 210000;
const VERIFY_TTL_MINUTES = 30;
const SESSION_TTL_HOURS = 12;
const SESSION_COOKIE = "__Host-rdm_session";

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

const nowIso = () => new Date().toISOString();
const randomToken = (bytes = 32) => {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(data, b => b.toString(16).padStart(2, "0")).join("");
};
const toBase64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const fromHex = hex => new Uint8Array(hex.match(/.{2}/g).map(x => parseInt(x, 16)));

async function sha256(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
}

async function hashPassword(password, saltHex) {
  const salt = saltHex ? fromHex(saltHex) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    hash: "SHA-256",
    salt,
    iterations: PASSWORD_ITERATIONS
  }, key, 256);
  return {
    hash: toBase64(bits),
    salt: Array.from(salt, b => b.toString(16).padStart(2, "0")).join("")
  };
}

async function readJson(request) {
  const type = request.headers.get("content-type") || "";
  if (!type.toLowerCase().includes("application/json")) return null;
  try { return await request.json(); } catch { return null; }
}

function sameOrigin(request, url) {
  const origin = request.headers.get("origin");
  return !origin || origin === url.origin;
}

function cookieValue(request, name) {
  const cookie = request.headers.get("cookie") || "";
  for (const part of cookie.split(";")) {
    const [key, ...value] = part.trim().split("=");
    if (key === name) return value.join("=");
  }
  return null;
}

function sessionCookie(token, maxAge) {
  return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}

async function audit(env, eventType, userId = null, metadata = {}) {
  await env.DB.prepare(
    "INSERT INTO audit_logs (id, user_id, event_type, metadata_json) VALUES (?, ?, ?, ?)"
  ).bind(crypto.randomUUID(), userId, eventType, JSON.stringify(metadata)).run();
}

async function verifyEmailToken(env, rawToken) {
  if (!rawToken || !/^[a-f0-9]{64}$/i.test(rawToken)) return null;
  const tokenHash = await sha256(rawToken);
  const record = await env.DB.prepare(
    "SELECT user_id FROM email_verification_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?"
  ).bind(tokenHash, nowIso()).first();
  if (!record) return null;

  const usedAt = nowIso();
  const update = await env.DB.prepare(
    "UPDATE email_verification_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?"
  ).bind(usedAt, tokenHash, usedAt).run();
  if (!update.meta?.changes) return null;

  await env.DB.prepare(
    "UPDATE users SET email_verified_at = ?, updated_at = ? WHERE id = ? AND email_verified_at IS NULL"
  ).bind(usedAt, usedAt, record.user_id).run();
  await audit(env, "email_verified", record.user_id);
  return record.user_id;
}

async function register(request, env, url) {
  if (!sameOrigin(request, url)) return json({ error: "origin_not_allowed" }, 403);
  const body = await readJson(request);
  const email = typeof body?.email === "string" ? body.email.trim().toLowerCase() : "";
  const password = typeof body?.password === "string" ? body.password : "";
  const displayName = typeof body?.displayName === "string" ? body.displayName.trim().slice(0, 100) : null;

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    return json({ error: "invalid_email" }, 400);
  }
  if (password.length < 12 || password.length > 128) {
    return json({ error: "password_must_be_12_to_128_characters" }, 400);
  }
  if (!env.RESEND_API_KEY) return json({ error: "email_service_unavailable" }, 503);

  const existing = await env.DB.prepare("SELECT id FROM users WHERE email = ?").bind(email).first();
  if (existing) {
    return json({ message: "If the address can be registered, a verification email will be sent." }, 202);
  }

  const userId = crypto.randomUUID();
  const rawToken = randomToken();
  const tokenHash = await sha256(rawToken);
  const passwordData = await hashPassword(password);
  const createdAt = nowIso();
  const expiresAt = new Date(Date.now() + VERIFY_TTL_MINUTES * 60_000).toISOString();

  try {
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO users (id, email, status, created_at, updated_at) VALUES (?, ?, 'active', ?, ?)"
      ).bind(userId, email, createdAt, createdAt),
      env.DB.prepare(
        "INSERT INTO credentials (user_id, password_hash, password_salt, algorithm, iterations, changed_at) VALUES (?, ?, ?, 'PBKDF2-SHA256', ?, ?)"
      ).bind(userId, passwordData.hash, passwordData.salt, PASSWORD_ITERATIONS, createdAt),
      env.DB.prepare(
        "INSERT INTO user_profiles (user_id, display_name, created_at, updated_at) VALUES (?, ?, ?, ?)"
      ).bind(userId, displayName, createdAt, createdAt),
      env.DB.prepare(
        "INSERT INTO email_verification_tokens (token_hash, user_id, expires_at) VALUES (?, ?, ?)"
      ).bind(tokenHash, userId, expiresAt)
    ]);
  } catch (error) {
    if ((error?.message || "").toLowerCase().includes("unique")) {
      return json({ message: "If the address can be registered, a verification email will be sent." }, 202);
    }
    throw error;
  }

  const verifyUrl = new URL("/verify-email", env.ISSUER_URL || url.origin);
  verifyUrl.searchParams.set("token", rawToken);
  const safeName = (displayName || "there").replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));

  try {
    await sendEmail(env, {
      to: email,
      subject: "Verify your Reverb Daily Media account",
      text: `Hi ${displayName || "there"}, verify your email within 30 minutes: ${verifyUrl.toString()}`,
      html: `<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#212121"><h2>Verify your email</h2><p>Hi ${safeName},</p><p>Confirm your email address to activate your Reverb Daily Media identity account.</p><p><a href="${verifyUrl.toString()}" style="display:inline-block;padding:12px 20px;background:#ff7400;color:#fff;text-decoration:none;border-radius:6px">Verify email</a></p><p>This link expires in 30 minutes. If you did not create this account, you can ignore this email.</p></div>`
    });
  } catch {
    await audit(env, "registration_email_failed", userId);
    return json({ error: "verification_email_could_not_be_sent" }, 503);
  }

  await audit(env, "registration_created", userId);
  return json({ message: "Check your email for a verification link. It expires in 30 minutes." }, 201);
}

async function login(request, env, url) {
  if (!sameOrigin(request, url)) return json({ error: "origin_not_allowed" }, 403);
  const body = await readJson(request);
  const email = typeof body?.email === "string" ? body.email.trim().toLowerCase() : "";
  const password = typeof body?.password === "string" ? body.password : "";
  if (!email || !password || password.length > 128) return json({ error: "invalid_credentials" }, 401);

  const user = await env.DB.prepare(
    "SELECT u.id, u.email, u.email_verified_at, u.status, c.password_hash, c.password_salt, c.iterations FROM users u JOIN credentials c ON c.user_id = u.id WHERE u.email = ?"
  ).bind(email).first();

  if (!user || user.status !== "active") return json({ error: "invalid_credentials" }, 401);
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    hash: "SHA-256",
    salt: fromHex(user.password_salt),
    iterations: Math.min(Math.max(Number(user.iterations) || PASSWORD_ITERATIONS, 100_000), 600_000)
  }, key, 256);
  const actual = toBase64(bits);
  if (actual !== user.password_hash) {
    await audit(env, "login_failed", user.id);
    return json({ error: "invalid_credentials" }, 401);
  }
  if (!user.email_verified_at) {
    return json({ error: "email_not_verified" }, 403);
  }

  const rawSession = randomToken();
  const tokenHash = await sha256(rawSession);
  const createdAt = nowIso();
  const expiresAt = new Date(Date.now() + SESSION_TTL_HOURS * 3_600_000).toISOString();
  await env.DB.prepare(
    "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)"
  ).bind(tokenHash, user.id, createdAt, expiresAt).run();
  await audit(env, "login_succeeded", user.id);

  return json({
    authenticated: true,
    user: { id: user.id, email: user.email, emailVerified: true },
    expiresAt
  }, 200, { "set-cookie": sessionCookie(rawSession, SESSION_TTL_HOURS * 3600) });
}

async function currentUser(request, env) {
  const rawSession = cookieValue(request, SESSION_COOKIE);
  if (!rawSession || !/^[a-f0-9]{64}$/i.test(rawSession)) return null;
  const tokenHash = await sha256(rawSession);
  const record = await env.DB.prepare(
    "SELECT u.id, u.email, u.email_verified_at, u.status FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ?"
  ).bind(tokenHash, nowIso()).first();
  if (!record || record.status !== "active" || !record.email_verified_at) return null;
  await env.DB.prepare("UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?")
    .bind(nowIso(), tokenHash).run();
  return { id: record.id, email: record.email, emailVerified: true };
}

async function logout(request, env, url) {
  if (!sameOrigin(request, url)) return json({ error: "origin_not_allowed" }, 403);
  const rawSession = cookieValue(request, SESSION_COOKIE);
  if (rawSession && /^[a-f0-9]{64}$/i.test(rawSession)) {
    await env.DB.prepare("UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL")
      .bind(nowIso(), await sha256(rawSession)).run();
  }
  return json({ authenticated: false }, 200, {
    "set-cookie": sessionCookie("", 0)
  });
}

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

    try {
      const oauthResponse = await handleOAuth(request, env, url);
      if (oauthResponse) return oauthResponse;

      if (method === "GET" && url.pathname === "/") {
        return json({
          service: "Reverb Daily Media Identity",
          status: "account_authentication_beta",
          issuer: env.ISSUER_URL || url.origin,
          authentication: "registration_login_email_verification"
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

      if (method === "POST" && url.pathname === "/v1/register") {
        return await register(request, env, url);
      }

      if (method === "GET" && url.pathname === "/verify-email") {
        const userId = await verifyEmailToken(env, url.searchParams.get("token"));
        if (!userId) return json({ error: "verification_link_invalid_or_expired" }, 400);
        return json({ verified: true, message: "Email address verified. You can now sign in." });
      }

      if (method === "POST" && url.pathname === "/v1/login") {
        return await login(request, env, url);
      }

      if (method === "POST" && url.pathname === "/v1/logout") {
        return await logout(request, env, url);
      }

      if (method === "GET" && url.pathname === "/v1/me") {
        const user = await currentUser(request, env);
        return user ? json({ authenticated: true, user }) : json({ authenticated: false }, 401);
      }

      if (method === "GET" && url.pathname === "/robots.txt") {
        return new Response("User-agent: *\nDisallow: /\n", {
          headers: { "content-type": "text/plain; charset=utf-8" }
        });
      }

      return json({ error: "not_found" }, 404);
    } catch (error) {
      console.error("Identity request failed:", error?.message || error);
      return json({ error: "internal_server_error" }, 500);
    }
  }
};
