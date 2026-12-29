import path from "node:path";

const EXTS = new Set([
  ".js", ".mjs", ".cjs", ".ts", ".json", ".yml", ".yaml", ".sh", ".bash",
  ".caddy", ".vcl", ".conf", ".cfg", ".ini", ".toml", ".env",
  ".vol", ".crush", ".txt", ".service", ".timer", ".socket", ".unit", ".params", ".rules",
]);
const BASENAMES = new Set([
  "caddyfile", "default.vcl", "varnish.params", "ceph.conf", "crush.txt",
  "glusterd.vol", "fstab", "zfs.conf", "lvm.conf", "mdadm.conf", "sysctl.conf",
  "minio.env", "corosync.conf", "datacenter.cfg", "resources.cfg", "groups.cfg",
  "vm_config.json", "firecracker.json", "config.toml", "hosts.toml", "seccomp.json",
  "dockerfile", "makefile",
]);

export function isEligibleFile(filePath) {
  const norm = String(filePath || "").toLowerCase();
  const base = path.basename(norm);
  if (norm.endsWith(".d.ts") || norm.endsWith(".min.js") || base === "package-lock.json" || base === "last-scan.json") return false;
  if (BASENAMES.has(base)) return true;
  return EXTS.has(path.extname(norm));
}

function codeLines(text, ext, fileLabel = "") {
  let src = String(text || "");
  const lower = String(ext || "").toLowerCase();
  const base = path.basename(String(fileLabel || "").toLowerCase());
  const isVcl = lower === ".vcl" || base === "default.vcl";
  const isSlashLang = isVcl || lower === ".js" || lower === ".mjs" || lower === ".cjs" || lower === ".ts";
  const isIniLike = lower === ".ini" || lower === ".service" || lower === ".timer" || lower === ".socket" || lower === ".unit" || base === "ceph.conf";

  if (isSlashLang) {
    src = src.replace(/(^|[ \t])\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
  }

  return src.split(/\r?\n/).map((line) => {
    if (/^\s*#!/.test(line)) return line;
    if (/^\s*#/.test(line)) return "";
    if (isIniLike && /^\s*;/.test(line)) return "";
    let out = line;
    if (isSlashLang) {
      out = out.replace(/(^|[^:"'\\])\/\/.*$/, "$1");
    }
    if (lower !== ".json") {
      out = out.replace(/(^|\s)#(?![!{]).*$/, "$1");
    }
    return out;
  });
}

export function scanText(rawText, fileLabel = "Caddyfile") {
  const ext = path.extname(String(fileLabel).toLowerCase());
  const rawLines = String(rawText || "").split(/\r?\n/);
  const lines = codeLines(rawText, ext, fileLabel);
  const full = lines.join("\n");
  const findings = [];
  const push = (ruleId, severity, i, col, message, fixHint) => {
    findings.push({ ruleId, severity, file: fileLabel, line: i + 1, column: Math.max(1, col + 1), snippet: String(rawLines[i] || "").trim().slice(0, 140), message, fixHint });
  };
  let fHttps = false, fSkip = false, fAdmin = false, fWeakTls = false, fProxy = false;

  for (let i = 0; i < lines.length; i += 1) {
    const code = lines[i];
    if (!code.trim()) continue;
    if (!fHttps && (/(?:^|\s)auto_https\s+off\b/i.test(code) || /(?:^|\s)tls\s+off\b/i.test(code) || /^\s*http:\/\/(?!localhost\b|127\.0\.0\.1\b|\[::1\])[^\s{]+\s*\{/i.test(code) || /["']?disable["']?\s*:\s*true\b/i.test(code) && /automatic_https/i.test(full))) {
      fHttps = true;
      push("CADDY_AUTO_HTTPS_DISABLED_OR_TLS_OFF", "CRITICAL", i, 0,
        "Caddy disables automatic HTTPS or exposes a production site over plaintext http://.",
        "Keep auto_https enabled and serve external hostnames over HTTPS with managed TLS certificates.");
    }
    if (!fSkip && (/\btls_insecure_skip_verify\b/i.test(code) || /["']?insecure_skip_verify["']?\s*:\s*true\b/i.test(code))) {
      fSkip = true;
      push("CADDY_UPSTREAM_TLS_INSECURE_SKIP_VERIFY", "CRITICAL", i, 0,
        "Caddy reverse_proxy disables upstream TLS certificate verification, enabling MITM attacks.",
        "Remove tls_insecure_skip_verify and pin tls_trusted_ca_certs + tls_server_name instead.");
    }
    if (!fAdmin && (/^\s*admin\s+(?:0\.0\.0\.0:\d+|\[::\]:\d+|:\d+)\b/i.test(code) || /["']?listen["']?\s*:\s*["']?(?:0\.0\.0\.0:\d+|\[::\]:\d+|:\d+)["']?/i.test(code))) {
      fAdmin = true;
      push("CADDY_ADMIN_API_PUBLIC_EXPOSED", "CRITICAL", i, 0,
        "Caddy Admin API is bound to a non-loopback address (0.0.0.0 or :2019), exposing full config takeover.",
        "Bind the admin endpoint strictly to 127.0.0.1:2019 or disable it with admin off.");
    }
    if (!fWeakTls && (/\bprotocols\s+[^\n]*\b(?:ssl3|tls1\.0|tls1\.1)\b/i.test(code) || /\b(?:TLS_RSA_WITH_3DES|TLS_ECDHE_RSA_WITH_RC4|TLS_RSA_WITH_RC4)\b/i.test(code) || /["']?protocol_min["']?\s*:\s*["']?(?:ssl3|tls1\.0|tls1\.1)["']?/i.test(code))) {
      fWeakTls = true;
      push("CADDY_WEAK_TLS_PROTOCOL_OR_CIPHERS", "HIGH", i, 0,
        "Caddy enables deprecated TLS 1.0/1.1 protocols or weak RC4/3DES cipher suites.",
        "Enforce protocols tls1.2 tls1.3 and use Caddy default modern AEAD ciphers.");
    }
    if (!fProxy && (/\btrusted_proxies\s+static\s+(?:0\.0\.0\.0\/0|::\/0)\b/i.test(code) || /\bheader_up\s+Host\s+\{http\.request\.header\.Host\}/i.test(code))) {
      fProxy = true;
      push("CADDY_TRUSTED_PROXIES_ALL_OR_MISSING_HEADERS", "HIGH", i, 0,
        "Caddy trusts X-Forwarded-For from 0.0.0.0/0 or blindly forwards spoofable Host headers.",
        "Restrict trusted_proxies to private_ranges or known LB CIDRs and add HSTS/nosniff/DENY headers.");
    }
  }

  if (!fProxy && /\breverse_proxy\b/i.test(full) && (!/Strict-Transport-Security/i.test(full) || !/X-Content-Type-Options/i.test(full))) {
    const idx = Math.max(0, lines.findIndex((l) => /\breverse_proxy\b/i.test(l)));
    push("CADDY_TRUSTED_PROXIES_ALL_OR_MISSING_HEADERS", "HIGH", idx, 0,
      "Caddy reverse_proxy site omits Strict-Transport-Security or X-Content-Type-Options response headers.",
      "Add a header block setting Strict-Transport-Security, X-Content-Type-Options nosniff, and X-Frame-Options DENY.");
  }
  return findings;
}
