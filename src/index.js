/**
 * hjlab-secure Worker
 *
 * Route: tunnel.hjlab.biz/secure*  (protected by Cloudflare Access)
 *
 *   GET /secure            -> HTML: "${EMAIL} authenticated at ${TIMESTAMP} from ${COUNTRY}"
 *                             ${COUNTRY} links to /secure/${COUNTRY}
 *   GET /secure/${COUNTRY} -> flag image from a private R2 bucket (binding: FLAGS)
 *
 * Identity comes from the Cloudflare Access JWT (Cf-Access-Jwt-Assertion header).
 * When TEAM_DOMAIN and POLICY_AUD are set, the JWT signature, audience, issuer
 * and expiry are verified against the Access public keys before it is trusted.
 */

const COUNTRY_RE = /^[A-Za-z]{2}$/;
const IMAGE_EXTENSIONS = [
  ["svg", "image/svg+xml"],
  ["png", "image/png"],
  ["webp", "image/webp"],
  ["jpg", "image/jpeg"],
];

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", { status: 405, headers: { Allow: "GET, HEAD" } });
    }

    // /secure
    if (path === "/secure") {
      return handleIdentity(request, env, ctx);
    }

    // /secure/{COUNTRY}
    const m = path.match(/^\/secure\/([^/]+)$/);
    if (m) {
      return handleFlag(m[1], request, env);
    }

    return new Response("Not Found", { status: 404, headers: { "Content-Type": "text/plain; charset=utf-8" } });
  },
};

/* ------------------------------------------------------------------ */
/* /secure                                                             */
/* ------------------------------------------------------------------ */

async function handleIdentity(request, env, ctx) {
  let identity;
  try {
    identity = await getIdentity(request, env, ctx);
  } catch (err) {
    return new Response(`Unauthorized: ${err.message}`, {
      status: 401,
      headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
    });
  }

  const country = (request.cf && request.cf.country) || "XX";
  const timestamp = identity.authTime.toISOString();

  const email = escapeHtml(identity.email);
  const cc = escapeHtml(country);
  const sentence =
    `${email} authenticated at ${escapeHtml(timestamp)} from ` +
    `<a href="/secure/${encodeURIComponent(country)}">${cc}</a>`;

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authenticated · tunnel.hjlab.biz</title>
<style>
  :root { --bg:#f7f7f8; --card:#fff; --text:#1d1d1f; --muted:#6e6e73; --line:#e5e5ea; --cf:#f38020; }
  @media (prefers-color-scheme: dark) { :root { --bg:#111114; --card:#1c1c1f; --text:#f2f2f7; --muted:#a1a1a6; --line:#2c2c30; } }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
         font-family:-apple-system,"Segoe UI","Apple SD Gothic Neo","Malgun Gothic",sans-serif;
         background:var(--bg); color:var(--text); }
  main { background:var(--card); border:1px solid var(--line); border-radius:14px; padding:32px 36px; max-width:720px; margin:24px; }
  .label { font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:.06em; }
  p.result { font-size:20px; line-height:1.5; margin:8px 0 20px; word-break:break-word; }
  a { color:var(--cf); font-weight:700; }
  dl { display:grid; grid-template-columns:max-content 1fr; gap:6px 16px; font-size:13px; margin:0; color:var(--muted); }
  dt { font-weight:600; } dd { margin:0; font-family:ui-monospace,Consolas,monospace; color:var(--text); }
</style>
</head>
<body>
<main>
  <div class="label">Cloudflare Access · Workers</div>
  <p class="result">${sentence}</p>
  <dl>
    <dt>Identity source</dt><dd>${escapeHtml(identity.source)}</dd>
    <dt>Served by</dt><dd>Cloudflare Worker at ${escapeHtml(request.cf?.colo || "-")}</dd>
  </dl>
</main>
</body>
</html>`;

  return new Response(html, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "private, no-store",
    },
  });
}

/* ------------------------------------------------------------------ */
/* /secure/{COUNTRY}                                                   */
/* ------------------------------------------------------------------ */

async function handleFlag(rawCountry, request, env) {
  const country = decodeURIComponent(rawCountry);
  if (!COUNTRY_RE.test(country)) {
    return new Response("Invalid country code", { status: 400, headers: { "Content-Type": "text/plain; charset=utf-8" } });
  }
  if (!env.FLAGS) {
    return new Response("R2 binding FLAGS is not configured", { status: 500, headers: { "Content-Type": "text/plain; charset=utf-8" } });
  }

  const base = country.toLowerCase();
  for (const [ext, fallbackType] of IMAGE_EXTENSIONS) {
    const object = await env.FLAGS.get(`${base}.${ext}`);
    if (!object) continue;

    const headers = new Headers();
    object.writeHttpMetadata(headers);
    // Use the stored Content-Type when present, otherwise derive it from the extension.
    if (!headers.get("Content-Type") || headers.get("Content-Type") === "application/octet-stream") {
      headers.set("Content-Type", fallbackType);
    }
    headers.set("ETag", object.httpEtag);
    headers.set("Cache-Control", "private, max-age=3600");
    headers.set("X-Content-Type-Options", "nosniff");
    if (fallbackType === "image/svg+xml") {
      // SVGs can carry scripts; forbid them when the flag is opened directly.
      headers.set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox");
    }

    return new Response(request.method === "HEAD" ? null : object.body, { status: 200, headers });
  }

  return new Response(`No flag found for ${country.toUpperCase()}`, {
    status: 404,
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
}

/* ------------------------------------------------------------------ */
/* Identity from Cloudflare Access                                     */
/* ------------------------------------------------------------------ */

async function getIdentity(request, env, ctx) {
  const token = request.headers.get("Cf-Access-Jwt-Assertion") || getCookie(request, "CF_Authorization");
  if (!token) {
    throw new Error("missing Cloudflare Access token");
  }

  const verify = Boolean(env.TEAM_DOMAIN && env.POLICY_AUD);
  const payload = verify ? await verifyAccessJwt(token, env, ctx) : decodeJwtPayload(token);

  const email = payload.email || request.headers.get("Cf-Access-Authenticated-User-Email");
  if (!email) {
    throw new Error("token has no email claim");
  }

  // iat = when Access issued the token, i.e. when the user authenticated.
  const authTime = payload.iat ? new Date(payload.iat * 1000) : new Date();

  return {
    email,
    authTime,
    source: verify ? "Access JWT (signature verified)" : "Access JWT (not verified - set TEAM_DOMAIN and POLICY_AUD)",
  };
}

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  for (const part of cookie.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
}

function base64UrlToBytes(input) {
  const b64 = input.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(input.length / 4) * 4, "=");
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function decodeJwtPart(part) {
  return JSON.parse(new TextDecoder().decode(base64UrlToBytes(part)));
}

function decodeJwtPayload(token) {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("malformed token");
  return decodeJwtPart(parts[1]);
}

let jwksCache = { keys: null, fetchedAt: 0 };

async function getAccessKeys(teamDomain) {
  const now = Date.now();
  if (jwksCache.keys && now - jwksCache.fetchedAt < 10 * 60 * 1000) return jwksCache.keys;
  const res = await fetch(`${teamDomain.replace(/\/+$/, "")}/cdn-cgi/access/certs`);
  if (!res.ok) throw new Error(`cannot fetch Access certs (${res.status})`);
  const { keys } = await res.json();
  jwksCache = { keys, fetchedAt: now };
  return keys;
}

async function verifyAccessJwt(token, env) {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("malformed token");
  const [h, p, s] = parts;
  const header = decodeJwtPart(h);
  const payload = decodeJwtPart(p);

  if (header.alg !== "RS256") throw new Error("unexpected token algorithm");

  const keys = await getAccessKeys(env.TEAM_DOMAIN);
  const jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) throw new Error("signing key not found");

  const key = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const ok = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    key,
    base64UrlToBytes(s),
    new TextEncoder().encode(`${h}.${p}`),
  );
  if (!ok) throw new Error("invalid token signature");

  const nowSec = Math.floor(Date.now() / 1000);
  if (payload.exp && payload.exp < nowSec) throw new Error("token expired");

  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!aud.includes(env.POLICY_AUD)) throw new Error("token audience mismatch");

  const iss = env.TEAM_DOMAIN.replace(/\/+$/, "");
  if (payload.iss && payload.iss !== iss) throw new Error("token issuer mismatch");

  return payload;
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}
