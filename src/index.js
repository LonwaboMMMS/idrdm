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
        status: " 초기ising",
        issuer: env.ISSUER_URL || url.origin,
        environment: env.ENVIRONMENT || "development"
      });
    }

    if (request.method === "GET" && url.pathname === "/health") {
      const databaseConfigured = Boolean(env.DB);
      return json({
        service: "reverb-identity",
        status: databaseConfigured ? "ok" : "database_not_configured",
        database: databaseConfigured ? "bound" : "not_bound"
      }, databaseConfigured ? 200 : 503);
    }

    return json({ error: "not_found" }, 404);
  }
};