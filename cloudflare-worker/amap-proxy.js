/**
 * 今日兼职 - 高德地图 JS API 安全代理
 *
 * Cloudflare Worker secrets:
 *   AMAP_SECURITY_JS_CODE  高德 JS API 安全密钥（绝不提交到 Git）
 *
 * Worker variables:
 *   ALLOWED_ORIGIN  https://2604543662.github.io
 *
 * Routes only the AMap Place Search and Geocoder Web Service endpoints.
 */
const UPSTREAM = "https://restapi.amap.com";
const PREFIX = "/_AMapService";
const ALLOWED_PATHS = [
  /^\/v3\/place\/(text|around|polygon|detail)$/,
  /^\/v3\/geocode\/(geo|regeo)$/
];

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    const allowedOrigin = env.ALLOWED_ORIGIN || "https://2604543662.github.io";
    const corsOrigin = origin === allowedOrigin ? origin : "";

    if (request.method === "OPTIONS") {
      if (!corsOrigin) return new Response("Forbidden", { status: 403 });
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": corsOrigin,
          "Access-Control-Allow-Methods": "GET, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type",
          "Access-Control-Max-Age": "86400",
          "Vary": "Origin"
        }
      });
    }

    if (request.method !== "GET") return new Response("Method Not Allowed", { status: 405 });
    if (!corsOrigin) return new Response("Origin not allowed", { status: 403 });

    const incoming = new URL(request.url);
    if (!incoming.pathname.startsWith(PREFIX + "/")) {
      return new Response("Not Found", { status: 404 });
    }

    const apiPath = incoming.pathname.slice(PREFIX.length);
    if (!ALLOWED_PATHS.some(pattern => pattern.test(apiPath))) {
      return new Response("API path not allowed", { status: 403 });
    }
    if (!env.AMAP_SECURITY_JS_CODE) {
      return new Response("Worker secret AMAP_SECURITY_JS_CODE is not configured", { status: 503 });
    }

    const upstreamUrl = new URL(UPSTREAM + apiPath);
    incoming.searchParams.forEach((value, key) => {
      if (key.toLowerCase() !== "jscode") upstreamUrl.searchParams.append(key, value);
    });
    upstreamUrl.searchParams.set("jscode", env.AMAP_SECURITY_JS_CODE);

    try {
      const upstream = await fetch(upstreamUrl.toString(), {
        method: "GET",
        headers: { "Accept": "application/json" }
      });
      const headers = new Headers(upstream.headers);
      headers.set("Access-Control-Allow-Origin", corsOrigin);
      headers.set("Vary", "Origin");
      headers.set("Cache-Control", "no-store");
      headers.delete("content-encoding");
      headers.delete("content-length");
      return new Response(upstream.body, {
        status: upstream.status,
        statusText: upstream.statusText,
        headers
      });
    } catch {
      return new Response("AMap upstream request failed", {
        status: 502,
        headers: {
          "Access-Control-Allow-Origin": corsOrigin,
          "Content-Type": "text/plain; charset=utf-8",
          "Vary": "Origin"
        }
      });
    }
  }
};
