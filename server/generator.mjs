function parseKv(input, allowedKeys) {
  const out = {};
  const raw = String(input || "").trim();
  if (!raw) return { ok: true, kv: out };
  for (const part of raw.split(/\s+/)) {
    const idx = part.indexOf("=");
    if (idx <= 0 || idx === part.length - 1) return { ok: false, error: "Invalid token (expected key=value): " + part };
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (!allowedKeys.has(k)) return { ok: false, error: "Unknown key: " + k };
    if (Object.prototype.hasOwnProperty.call(out, k)) return { ok: false, error: "Duplicate key: " + k };
    out[k] = v;
  }
  return { ok: true, kv: out };
}
function parseBool(v, fallback) {
  if (v === undefined) return { ok: true, val: fallback };
  const s = String(v).toLowerCase();
  if (s === "true") return { ok: true, val: true };
  if (s === "false") return { ok: true, val: false };
  return { ok: false, error: "Expected boolean true|false, got: " + v };
}
const ALLOWED = new Set(["domain", "upstream", "email", "adminListen", "hstsMaxAge"]);
export function generate({ input = "domain=app.example.com upstream=127.0.0.1:8080 email=ops@example.com adminListen=127.0.0.1:2019 hstsMaxAge=31536000" } = {}) {
  const parsed = parseKv(input, ALLOWED);
  if (!parsed.ok) return parsed;
  const kv = parsed.kv;
  const domain = String(kv.domain || "app.example.com").trim();
  const upstream = String(kv.upstream || "127.0.0.1:8080").trim();
  const email = String(kv.email || "ops@example.com").trim();
  const adminListen = String(kv.adminListen || "127.0.0.1:2019").trim();
  const hstsMaxAge = Number(kv.hstsMaxAge || 31536000);
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]+)+$/i.test(domain) || /^http:\/\//i.test(domain)) {
    return { ok: false, error: "domain must be a valid HTTPS FQDN without http:// scheme." };
  }
  if (!/^[a-z0-9.-]+:\d{2,5}$/i.test(upstream)) {
    return { ok: false, error: "upstream must match host:port (e.g. 127.0.0.1:8080)." };
  }
  if (!/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(email)) {
    return { ok: false, error: "email must be a valid ACME contact email address." };
  }
  if (adminListen !== "off" && !/^(?:127\.0\.0\.1|localhost):\d{2,5}$/.test(adminListen)) {
    return { ok: false, error: "adminListen must be off or loopback (127.0.0.1:<port> / localhost:<port>)." };
  }
  if (!Number.isInteger(hstsMaxAge) || hstsMaxAge < 86400 || hstsMaxAge > 63072000) {
    return { ok: false, error: "hstsMaxAge must be an integer between 86400 and 63072000 seconds." };
  }
  const lines = [
    "{",
    "    email " + email,
    "    admin " + adminListen,
    "    servers {",
    "        trusted_proxies static private_ranges",
    "    }",
    "}",
    "",
    domain + " {",
    "    tls {",
    "        protocols tls1.2 tls1.3",
    "    }",
    "    header {",
    '        Strict-Transport-Security "max-age=' + hstsMaxAge + '; includeSubDomains; preload"',
    '        X-Content-Type-Options "nosniff"',
    '        X-Frame-Options "DENY"',
    "        -Server",
    "    }",
    "    reverse_proxy " + upstream + " {",
    "        header_up X-Real-IP {remote_host}",
    "        transport http {",
    "            dial_timeout 5s",
    "            response_header_timeout 30s",
    "        }",
    "    }",
    "}",
  ];
  return { ok: true, domain, upstream, email, adminListen, hstsMaxAge, code: lines.join("\n") + "\n" };
}
