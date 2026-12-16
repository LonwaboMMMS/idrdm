const SESSION_COOKIE = "__Host-rdm_session";
const AUTH_CODE_TTL_SECONDS = 300;
const ACCESS_TTL_SECONDS = 900;
const REFRESH_TTL_SECONDS = 60 * 60 * 24 * 30;

const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), {
  status,
  headers: {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    pragma: "no-cache",
    "x-content-type-options": "nosniff",
    ...headers
  }
});

const now = () => new Date();
const iso = () => now().toISOString();
const b64u = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)))
  .replace(/=/g, "").replaceAll("+", "-").replaceAll("/", "_");
const utf8 = value => new TextEncoder().encode(value);
const randomToken = (bytes = 32) => b64u(crypto.getRandomValues(new Uint8Array(bytes)));

async function digest(value) {
  const out = await crypto.subtle.digest("SHA-256", utf8(value));
  return Array.from(new Uint8Array(out), b => b.toString(16).padStart(2, "0")).join("");
}

function cookie(request, name) {
  for (const part of (request.headers.get("cookie") || "").split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) return rest.join("=");
  }
  return null;
}

async function getUser(request, env) {
  const token = cookie(request, SESSION_COOKIE);
  if (!token || !/^[a-f0-9]{64}$/i.test(token)) return null;
  const tokenHash = await digest(token);
  return await env.DB.prepare(`
    SELECT u.id, u.email, u.status, u.email_verified_at,
           p.display_name, p.avatar_url
    FROM sessions s JOIN users u ON u.id=s.user_id
    LEFT JOIN user_profiles p ON p.user_id=u.id
    WHERE s.token_hash=? AND s.revoked_at IS NULL AND s.expires_at>?
  `).bind(tokenHash, iso()).first();
}

function formBody(request) {
  return request.formData();
}

async function clientFor(env, clientId) {
  return env.DB.prepare(
    "SELECT client_id, name, allowed_scopes, is_active, client_type FROM oauth_clients WHERE client_id=?"
  ).bind(clientId).first();
}

async function validRedirect(env, clientId, redirectUri) {
  const row = await env.DB.prepare(
    "SELECT 1 AS ok FROM oauth_client_redirect_uris WHERE client_id=? AND redirect_uri=?"
  ).bind(clientId, redirectUri).first();
  return !!row;
}

function oauthError(error, description, status = 400) {
  return json({ error, error_description: description }, status, {
    "www-authenticate": "Bearer"
  });
}

async function signIdToken(env, user, clientId, scopes, nonce) {
  if (!env.OIDC_PRIVATE_JWK) throw new Error("OIDC_PRIVATE_JWK is not configured");
  const jwk = JSON.parse(env.OIDC_PRIVATE_JWK);
  const key = await crypto.subtle.importKey(
    "jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]
  );
  const issued = Math.floor(Date.now() / 1000);
  const payload = {
    iss: env.ISSUER_URL,
    sub: user.id,
    aud: clientId,
    iat: issued,
    exp: issued + ACCESS_TTL_SECONDS,
    auth_time: issued
  };
  if (nonce) payload.nonce = nonce;
  if (scopes.includes("email")) {
    payload.email = user.email;
    payload.email_verified = true;
  }
  if (scopes.includes("profile") && user.display_name) payload.name = user.display_name;
  if (scopes.includes("profile") && user.avatar_url) payload.picture = user.avatar_url;

  const header = b64u(utf8(JSON.stringify({ alg: "ES256", typ: "JWT", kid: jwk.kid || "rdm-2026-01" })));
  const body = b64u(utf8(JSON.stringify(payload)));
  const signingInput = header + "." + body;
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" }, key, utf8(signingInput)
  );
  return signingInput + "." + b64u(signature);
}

async function publicJwk(env) {
  if (!env.OIDC_PRIVATE_JWK) throw new Error("OIDC_PRIVATE_JWK is not configured");
  const jwk = JSON.parse(env.OIDC_PRIVATE_JWK);
  if (!jwk.x || !jwk.y || jwk.kty !== "EC" || jwk.crv !== "P-256") {
    throw new Error("OIDC_PRIVATE_JWK must contain a valid P-256 EC key");
  }
  return {
    kty: "EC",
    crv: "P-256",
    x: jwk.x,
    y: jwk.y,
    use: "sig",
    alg: "ES256",
    kid: jwk.kid || "rdm-2026-01"
  };
}

async function authorize(request, env, url) {
  const clientId = url.searchParams.get("client_id") || "";
  const redirectUri = url.searchParams.get("redirect_uri") || "";
  const responseType = url.searchParams.get("response_type");
  const challenge = url.searchParams.get("code_challenge") || "";
  const method = url.searchParams.get("code_challenge_method");
  const state = url.searchParams.get("state") || "";
  const nonce = url.searchParams.get("nonce");
  const requested = (url.searchParams.get("scope") || "").split(/\s+/).filter(Boolean);

  const client = await clientFor(env, clientId);
  if (!client || !client.is_active || client.client_type !== "public") {
    return oauthError("invalid_client", "Unknown or inactive public client.");
  }
  if (!await validRedirect(env, clientId, redirectUri)) {
    return oauthError("invalid_request", "The redirect URI is not registered.");
  }
  if (responseType !== "code") return oauthError("unsupported_response_type", "Only response_type=code is supported.");
  if (method !== "S256" || !/^[A-Za-z0-9_-]{43}$/.test(challenge)) {
    return oauthError("invalid_request", "PKCE S256 is required.");
  }
  if (!state || state.length > 512 || !/^[A-Za-z0-9._~-]+$/.test(state)) {
    return oauthError("invalid_request", "A valid state parameter is required.");
  }
  const allowed = new Set((client.allowed_scopes || "").split(/\s+/).filter(Boolean));
  if (!requested.length || requested.some(scope => !allowed.has(scope))) {
    return oauthError("invalid_scope", "One or more requested scopes are not allowed.");
  }
  if (!requested.includes("openid")) return oauthError("invalid_scope", "The openid scope is required.");
  if (nonce && nonce.length > 512) return oauthError("invalid_request", "Nonce is too long.");

  const user = await getUser(request, env);
  if (!user || user.status !== "active" || !user.email_verified_at) {
    const loginUrl = new URL("/login", env.ISSUER_URL);
    loginUrl.searchParams.set("return_to", url.pathname + url.search);
    return json({ error: "login_required", login_url: loginUrl.toString() }, 401);
  }

  const rawCode = randomToken(32);
  const codeHash = await digest(rawCode);
  const expires = new Date(Date.now() + AUTH_CODE_TTL_SECONDS * 1000).toISOString();
  await env.DB.prepare(`
    INSERT INTO oauth_codes
    (code_hash, client_id, user_id, redirect_uri, code_challenge, code_challenge_method, scopes, nonce, expires_at)
    VALUES (?, ?, ?, ?, ?, 'S256', ?, ?, ?)
  `).bind(codeHash, clientId, user.id, redirectUri, challenge, requested.join(" "), nonce, expires).run();

  const target = new URL(redirectUri);
  target.searchParams.set("code", rawCode);
  target.searchParams.set("state", state);
  return Response.redirect(target.toString(), 302);
}

async function token(request, env) {
  if (request.method !== "POST") return oauthError("invalid_request", "POST required.", 405);
  const type = request.headers.get("content-type") || "";
  if (!type.includes("application/x-www-form-urlencoded")) {
    return oauthError("invalid_request", "Use application/x-www-form-urlencoded.");
  }
  const form = await formBody(request);
  const grant = form.get("grant_type");
  const clientId = String(form.get("client_id") || "");
  const client = await clientFor(env, clientId);
  if (!client || !client.is_active || client.client_type !== "public") {
    return oauthError("invalid_client", "Unknown or inactive public client.", 401);
  }
  if (form.get("client_secret")) return oauthError("invalid_client", "Public clients must not send a client secret.", 401);

  if (grant === "authorization_code") {
    const code = String(form.get("code") || "");
    const redirectUri = String(form.get("redirect_uri") || "");
    const verifier = String(form.get("code_verifier") || "");
    if (!/^[A-Za-z0-9_-]{43,128}$/.test(verifier)) return oauthError("invalid_grant", "Invalid PKCE verifier.");
    const row = await env.DB.prepare(`
      SELECT * FROM oauth_codes
      WHERE code_hash=? AND client_id=? AND redirect_uri=? AND used_at IS NULL AND expires_at>?
    `).bind(await digest(code), clientId, redirectUri, iso()).first();
    if (!row || row.code_challenge_method !== "S256") return oauthError("invalid_grant", "Authorization code is invalid or expired.");
    const expected = b64u(await crypto.subtle.digest("SHA-256", utf8(verifier)));
    if (expected !== row.code_challenge) return oauthError("invalid_grant", "PKCE verification failed.");

    const usedAt = iso();
    const consumed = await env.DB.prepare(
      "UPDATE oauth_codes SET used_at=? WHERE code_hash=? AND used_at IS NULL AND expires_at>?"
    ).bind(usedAt, row.code_hash, usedAt).run();
    if (!consumed.meta?.changes) return oauthError("invalid_grant", "Authorization code has already been used.");

    const user = await env.DB.prepare(`
      SELECT u.id, u.email, u.status, u.email_verified_at, p.display_name, p.avatar_url
      FROM users u LEFT JOIN user_profiles p ON p.user_id=u.id WHERE u.id=?
    `).bind(row.user_id).first();
    if (!user || user.status !== "active" || !user.email_verified_at) return oauthError("invalid_grant", "User is no longer active.");

    const scopes = row.scopes.split(/\s+/).filter(Boolean);
    const access = randomToken();
    const refresh = randomToken();
    const family = crypto.randomUUID();
    const accessHash = await digest(access);
    const refreshHash = await digest(refresh);
    const accessExpiry = new Date(Date.now() + ACCESS_TTL_SECONDS * 1000).toISOString();
    const refreshExpiry = new Date(Date.now() + REFRESH_TTL_SECONDS * 1000).toISOString();
    await env.DB.batch([
      env.DB.prepare("INSERT INTO oauth_access_tokens (token_hash, client_id, user_id, scopes, expires_at) VALUES (?, ?, ?, ?, ?)")
        .bind(accessHash, clientId, user.id, row.scopes, accessExpiry),
      env.DB.prepare("INSERT INTO oauth_refresh_tokens (token_hash, family_id, client_id, user_id, scopes, expires_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(refreshHash, family, clientId, user.id, row.scopes, refreshExpiry)
    ]);
    const idToken = await signIdToken(env, user, clientId, scopes, row.nonce);
    return json({
      access_token: access,
      token_type: "Bearer",
      expires_in: ACCESS_TTL_SECONDS,
      refresh_token: refresh,
      id_token: idToken,
      scope: row.scopes
    });
  }

  if (grant === "refresh_token") {
    const oldToken = String(form.get("refresh_token") || "");
    const oldHash = await digest(oldToken);
    const row = await env.DB.prepare(
      "SELECT * FROM oauth_refresh_tokens WHERE token_hash=? AND client_id=?"
    ).bind(oldHash, clientId).first();
    if (!row) return oauthError("invalid_grant", "Refresh token is invalid.");
    if (row.used_at || row.revoked_at) {
      await env.DB.prepare("UPDATE oauth_refresh_tokens SET revoked_at=? WHERE family_id=? AND revoked_at IS NULL")
        .bind(iso(), row.family_id).run();
      return oauthError("invalid_grant", "Refresh token reuse detected; token family revoked.");
    }
    if (row.expires_at <= iso()) return oauthError("invalid_grant", "Refresh token expired.");

    const nextRefresh = randomToken();
    const nextHash = await digest(nextRefresh);
    const nextAccess = randomToken();
    const nextAccessHash = await digest(nextAccess);
    const accessExpiry = new Date(Date.now() + ACCESS_TTL_SECONDS * 1000).toISOString();
    const refreshExpiry = new Date(Date.now() + REFRESH_TTL_SECONDS * 1000).toISOString();
    const replacement = await env.DB.prepare(
      "UPDATE oauth_refresh_tokens SET used_at=?, replaced_by_hash=? WHERE token_hash=? AND used_at IS NULL AND revoked_at IS NULL"
    ).bind(iso(), nextHash, oldHash).run();
    if (!replacement.meta?.changes) return oauthError("invalid_grant", "Refresh token has already been used.");
    await env.DB.batch([
      env.DB.prepare("INSERT INTO oauth_refresh_tokens (token_hash, family_id, client_id, user_id, scopes, expires_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(nextHash, row.family_id, clientId, row.user_id, row.scopes, refreshExpiry),
      env.DB.prepare("INSERT INTO oauth_access_tokens (token_hash, client_id, user_id, scopes, expires_at) VALUES (?, ?, ?, ?, ?)")
        .bind(nextAccessHash, clientId, row.user_id, row.scopes, accessExpiry)
    ]);
    const user = await env.DB.prepare(
      "SELECT u.id, u.email, u.status, u.email_verified_at, p.display_name, p.avatar_url FROM users u LEFT JOIN user_profiles p ON p.user_id=u.id WHERE u.id=?"
    ).bind(row.user_id).first();
    if (!user || user.status !== "active" || !user.email_verified_at) return oauthError("invalid_grant", "User is no longer active.");
    const idToken = await signIdToken(env, user, clientId, row.scopes.split(/\s+/), null);
    return json({
      access_token: nextAccess,
      token_type: "Bearer",
      expires_in: ACCESS_TTL_SECONDS,
      refresh_token: nextRefresh,
      id_token: idToken,
      scope: row.scopes
    });
  }
  return oauthError("unsupported_grant_type", "Supported grants: authorization_code, refresh_token.");
}

async function userinfo(request, env) {
  const auth = request.headers.get("authorization") || "";
  const match = auth.match(/^Bearer ([A-Za-z0-9_-]+)$/);
  if (!match) return oauthError("invalid_token", "Bearer access token required.", 401);
  const row = await env.DB.prepare(`
    SELECT t.user_id, t.scopes, u.email, u.email_verified_at, p.display_name, p.avatar_url
    FROM oauth_access_tokens t
    JOIN users u ON u.id=t.user_id
    LEFT JOIN user_profiles p ON p.user_id=u.id
    WHERE t.token_hash=? AND t.revoked_at IS NULL AND t.expires_at>? AND u.status='active'
  `).bind(await digest(match[1]), iso()).first();
  if (!row) return oauthError("invalid_token", "Access token is invalid or expired.", 401);
  const scopes = row.scopes.split(/\s+/);
  const claims = { sub: row.user_id };
  if (scopes.includes("email")) {
    claims.email = row.email;
    claims.email_verified = !!row.email_verified_at;
  }
  if (scopes.includes("profile")) {
    if (row.display_name) claims.name = row.display_name;
    if (row.avatar_url) claims.picture = row.avatar_url;
  }
  return json(claims, 200, { "cache-control": "no-store" });
}

async function revoke(request, env) {
  const form = await formBody(request);
  const clientId = String(form.get("client_id") || "");
  const client = await clientFor(env, clientId);
  if (!client || client.client_type !== "public") return json({}, 200);
  const token = String(form.get("token") || "");
  if (!token) return json({}, 200);
  const hash = await digest(token);
  const at = iso();
  await env.DB.batch([
    env.DB.prepare("UPDATE oauth_access_tokens SET revoked_at=? WHERE token_hash=? AND client_id=? AND revoked_at IS NULL")
      .bind(at, hash, clientId),
    env.DB.prepare("UPDATE oauth_refresh_tokens SET revoked_at=? WHERE token_hash=? AND client_id=? AND revoked_at IS NULL")
      .bind(at, hash, clientId)
  ]);
  return json({}, 200);
}

function loginPage(url) {
  const returnTo = url.searchParams.get("return_to") || "/";
  let safeReturn = "/";
  if (returnTo.startsWith("/authorize?") && !returnTo.startsWith("//")) safeReturn = returnTo;
  const escapedReturn = JSON.stringify(safeReturn).replace(/</g, "\\u003c");
  const html = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Sign in · Reverb Identity</title><style>
  *{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#171717;color:#f4f4f4;font:16px Arial,sans-serif;padding:24px}
  main{width:min(100%,420px);padding:32px;border:1px solid #383838;border-radius:18px;background:#222}
  h1{margin:0 0 8px;font-size:25px}p{color:#bbb;line-height:1.5}label{display:block;margin:18px 0 7px}
  input{width:100%;padding:13px;border-radius:8px;border:1px solid #555;background:#151515;color:white;font-size:16px}
  button{width:100%;margin-top:22px;padding:14px;border:0;border-radius:8px;background:#ff7400;color:white;font-weight:700;font-size:16px;cursor:pointer}
  #message{min-height:24px;color:#ffb36f}</style><main><h1>Reverb Identity</h1><p>Sign in to continue to your Reverb Daily application.</p>
  <form id="login"><label for="email">Email address</label><input id="email" type="email" autocomplete="username" required>
  <label for="password">Password</label><input id="password" type="password" autocomplete="current-password" required>
  <button>Sign in</button><p id="message" role="status"></p></form></main>
  <script>
  const returnTo=${escapedReturn};
  document.getElementById("login").addEventListener("submit",async e=>{
    e.preventDefault();const message=document.getElementById("message");message.textContent="Signing in…";
    try{const r=await fetch("/v1/login",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({email:document.getElementById("email").value,password:document.getElementById("password").value})});
    const d=await r.json();if(!r.ok){message.textContent=d.error==="email_not_verified"?"Please verify your email before signing in.":"Email or password is incorrect.";return;}
    location.replace(returnTo);
    }catch{message.textContent="Unable to sign in. Please try again.";}
  });</script></html>`;
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "x-frame-options": "DENY" } });
}


function registrationPage(url) {
  const returnTo = url.searchParams.get("return_to") || "/";
  const safeReturn = returnTo.startsWith("/authorize?") && !returnTo.startsWith("//") ? returnTo : "/";
  const escapedReturn = JSON.stringify(safeReturn).replace(/</g, "\\u003c");
  const html = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Create account · Reverb Identity</title><style>
  *{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#171717;color:#f4f4f4;font:16px Arial,sans-serif;padding:24px}
  main{width:min(100%,440px);padding:32px;border:1px solid #383838;border-radius:18px;background:#222}
  h1{margin:0 0 8px;font-size:25px}p{color:#bbb;line-height:1.5}label{display:block;margin:16px 0 7px}
  input{width:100%;padding:13px;border-radius:8px;border:1px solid #555;background:#151515;color:white;font-size:16px}
  button{width:100%;margin-top:22px;padding:14px;border:0;border-radius:8px;background:#ff7400;color:white;font-weight:700;font-size:16px;cursor:pointer}
  #message{min-height:24px;color:#ffb36f}a{color:#ff9a45}</style><main><h1>Create your Reverb account</h1>
  <p>One secure account for Reverb Daily Media services, including Shop Reverb Daily.</p>
  <form id="register"><label for="name">Full name</label><input id="name" maxlength="100" autocomplete="name" required>
  <label for="email">Email address</label><input id="email" type="email" maxlength="254" autocomplete="email" required>
  <label for="password">Password</label><input id="password" type="password" minlength="12" maxlength="128" autocomplete="new-password" required>
  <button>Create account</button><p id="message" role="status"></p></form>
  <p>Already registered? <a id="signin" href="/login">Sign in</a></p></main>
  <script>
  const returnTo=${escapedReturn};document.getElementById("signin").href="/login?return_to="+encodeURIComponent(returnTo);
  document.getElementById("register").addEventListener("submit",async e=>{e.preventDefault();const m=document.getElementById("message");const b=e.currentTarget.querySelector("button");b.disabled=true;m.textContent="Creating account…";
  try{const r=await fetch("/v1/register",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({displayName:document.getElementById("name").value,email:document.getElementById("email").value,password:document.getElementById("password").value})});const d=await r.json();
  if(!r.ok)throw new Error(d.error==="email_service_unavailable"?"Registration email is temporarily unavailable. Please try again later.":d.error==="password_must_be_12_to_128_characters"?"Use a password between 12 and 128 characters.":"We could not create your account. Check your details and try again.");
  m.textContent="Check your inbox for the verification link. Once verified, sign in to continue to Shop Reverb Daily.";e.currentTarget.reset();
  }catch(err){m.textContent=err.message;b.disabled=false;}});</script></html>`;
  return new Response(html,{headers:{"content-type":"text/html; charset=utf-8","cache-control":"no-store","x-content-type-options":"nosniff","referrer-policy":"no-referrer","x-frame-options":"DENY"}});
}

export async function handleOAuth(request, env, url) {
  if (request.method === "GET" && url.pathname === "/login") return loginPage(url);\n  if (request.method === "GET" && url.pathname === "/register") return registrationPage(url);
  if (request.method === "GET" && url.pathname === "/.well-known/openid-configuration") {
    const issuer = env.ISSUER_URL;
    return json({
      issuer,
      authorization_endpoint: issuer + "/authorize",
      token_endpoint: issuer + "/token",
      userinfo_endpoint: issuer + "/userinfo",
      jwks_uri: issuer + "/jwks.json",
      revocation_endpoint: issuer + "/revoke",
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["ES256"],
      scopes_supported: ["openid", "profile", "email"],
      token_endpoint_auth_methods_supported: ["none"],
      code_challenge_methods_supported: ["S256"],
      claims_supported: ["sub", "iss", "aud", "exp", "iat", "nonce", "email", "email_verified", "name", "picture"]
    });
  }
  if (request.method === "GET" && url.pathname === "/jwks.json") {
    return json({ keys: [await publicJwk(env)] }, 200, { "cache-control": "public, max-age=300" });
  }
  if (url.pathname === "/authorize" && request.method === "GET") return authorize(request, env, url);
  if (url.pathname === "/token" && request.method === "POST") return token(request, env);
  if (url.pathname === "/userinfo" && request.method === "GET") return userinfo(request, env);
  if (url.pathname === "/revoke" && request.method === "POST") return revoke(request, env);
  return null;
}
