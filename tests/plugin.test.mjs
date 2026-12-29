import assert from "node:assert/strict";
import test from "node:test";
import { apply as applyPlugin } from "../index.mjs";
import { generate } from "../server/generator.mjs";
import { scanText } from "../server/scanner.mjs";

test("scanner catches all 5 Caddy TLS/proxy risks and ignores comments/clean Caddyfile", () => {
  const dirty = [
    "{",
    "    auto_https off",
    "    admin 0.0.0.0:2019",
    "    servers {",
    "        trusted_proxies static 0.0.0.0/0",
    "    }",
    "}",
    "app.example.com {",
    "    tls {",
    "        protocols tls1.0 tls1.2",
    "    }",
    "    reverse_proxy https://10.0.0.5:8443 {",
    "        transport http {",
    "            tls_insecure_skip_verify",
    "        }",
    "    }",
    "}",
  ].join("\n");
  assert.equal(new Set(scanText(dirty, "Caddyfile").map((f) => f.ruleId)).size, 5);
  const commented = dirty.split("\n").map((l) => "# " + l).join("\n");
  assert.equal(scanText(commented, "Caddyfile").length, 0);
  assert.equal(scanText(generate().code, "Caddyfile").length, 0);
});

test("generator validates strict Caddy params and emits clean Caddyfile", () => {
  assert.equal(generate({ input: "badtoken" }).ok, false);
  assert.equal(generate({ input: "unknownKey=1" }).ok, false);
  assert.equal(generate({ input: "adminListen=0.0.0.0:2019" }).ok, false);
  assert.equal(generate({ input: "domain=http://app.example.com" }).ok, false);
  const res = generate({ input: "domain=api.example.com upstream=127.0.0.1:9000 email=ops@example.com adminListen=127.0.0.1:2019 hstsMaxAge=31536000" });
  assert.equal(res.ok, true);
  assert.equal(res.code.includes("protocols tls1.2 tls1.3"), true);
  assert.equal(res.code.includes("Strict-Transport-Security"), true);
  assert.equal(scanText(res.code, "Caddyfile").length, 0);
});

test("Cordis plugin owner gate works", async () => {
  const routes = []; const tools = new Map();
  applyPlugin({ inject: (deps, fn) => {
    if (deps.includes("tools")) fn({ tools: { register: (t) => tools.set(t.name, t) } });
    if (deps.includes("webServer")) fn({ connection: { ownerId: "u1" }, webServer: { register: (r) => routes.push(r) } });
  }});
  let status = 0; const resMock = { headersSent: false, writeHead: (s) => { status = s; }, end: () => {} };
  await routes[0].handler({ method: "GET", url: "/dsh-caddy-tls-reverseproxy-shield/api/state", headers: {} }, resMock, { principal: { kind: "guest" } });
  assert.equal(status, 403);
  await routes[0].handler({ method: "GET", url: "/dsh-caddy-tls-reverseproxy-shield/api/state", headers: {} }, resMock, { principal: { kind: "owner" } });
  assert.equal(status, 200);
  assert.equal(tools.size, 2);
});
