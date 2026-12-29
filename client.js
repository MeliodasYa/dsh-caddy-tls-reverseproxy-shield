/**
 * dsh-caddy-tls-reverseproxy-shield — Browser UI (Apple HIG Caddy TLS & Proxy Shield Workbench, zero external deps).
 */
window.__ModuleLoader__.load({
  id: "dsh-caddy-tls-reverseproxy-shield",
  factory: (require) => {
    const React = require("react");
    const { useState, useEffect, useCallback } = React;
    const h = React.createElement;

    const PANEL_ID = "dsh-caddy-tls-reverseproxy-shield-panel";
    const SIDE_ID = "dsh-caddy-tls-reverseproxy-shield-side";
    const API_BASE = "/dsh-caddy-tls-reverseproxy-shield/api";
    const STYLE_ID = "dsh-caddy-tls-reverseproxy-shield-style";

    const I18N = {
      "en": {
        "filesScanned": "Files",
        "critical": "Critical",
        "liveAlerts": "Live Alerts",
        "scanning": "Auditing...",
        "title": "Caddy TLS & Proxy Shield",
        "subtitle": "Auto-HTTPS · Verified Upstreams · Loopback Admin · TLS 1.2/1.3 · Strict Headers",
        "auditTab": "Proxy Risks",
        "guardTab": "Caddyfile Gen",
        "hits": "Caddy Risks",
        "scanBtn": "Audit Caddy",
        "genBtn": "Generate Caddyfile",
        "noScan": "Click Audit Caddy to block disabled auto_https, public :2019 admin APIs, and spoofable proxies.",
        "cleanMsg": "Auto-HTTPS, TLS 1.2/1.3, verified upstreams, loopback admin API, and security headers set."
      },
      "zh": {
        "filesScanned": "已扫文件",
        "critical": "高危",
        "liveAlerts": "写入告警",
        "scanning": "正在审计...",
        "title": "Caddy TLS / 反代安全盾",
        "subtitle": "自动 HTTPS · 严校验上游 · 本机管理端口 · TLS 1.2/1.3 · 强制安全响应头",
        "auditTab": "反代与 TLS 隐患",
        "guardTab": "加固 Caddyfile",
        "hits": "Caddy 风险",
        "scanBtn": "审计 Caddy 配置",
        "genBtn": "生成加固 Caddyfile",
        "noScan": "点击「审计 Caddy 配置」，拦截关闭自动 HTTPS、公网暴露管理 API 与伪造代理头。",
        "cleanMsg": "自动 HTTPS、TLS 1.2/1.3、本机管理接口、安全响应头与私网代理信任均已就位！"
      }
    };

    const CSS = `
.ctr-root { --ctr-bg:#f5f5f7; --ctr-surface:#ffffff; --ctr-glass:rgba(255,255,255,0.78); --ctr-fill:rgba(118,118,128,0.12); --ctr-border:rgba(60,60,67,0.12); --ctr-text:#1d1d1f; --ctr-text-2:rgba(29,29,31,0.68); --ctr-blue:#0071e3; --ctr-green:#248a3d; --ctr-red:#d70015; --ctr-red-tint:rgba(255,59,48,0.14); --ctr-font:-apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text","PingFang SC",sans-serif; --ctr-mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace; font-family:var(--ctr-font); color:var(--ctr-text); background:var(--ctr-bg); height:100%; display:flex; flex-direction:column; overflow:hidden; -webkit-font-smoothing:antialiased; }
html.dark .ctr-root,[data-theme="dark"] .ctr-root,[data-color-mode="dark"] .ctr-root { --ctr-bg:#000000; --ctr-surface:#1c1c1e; --ctr-glass:rgba(28,28,30,0.78); --ctr-fill:rgba(118,118,128,0.24); --ctr-border:rgba(255,255,255,0.12); --ctr-text:#f5f5f7; --ctr-text-2:rgba(245,245,247,0.70); --ctr-blue:#0a84ff; --ctr-green:#30d158; --ctr-red:#ff453a; --ctr-red-tint:rgba(255,69,58,0.18); }
@media (prefers-color-scheme:dark) { .ctr-root { --ctr-bg:#000000; --ctr-surface:#1c1c1e; --ctr-glass:rgba(28,28,30,0.78); --ctr-fill:rgba(118,118,128,0.24); --ctr-border:rgba(255,255,255,0.12); --ctr-text:#f5f5f7; --ctr-text-2:rgba(245,245,247,0.70); --ctr-blue:#0a84ff; --ctr-green:#30d158; --ctr-red:#ff453a; --ctr-red-tint:rgba(255,69,58,0.18); } }
.ctr-num { font-variant-numeric:tabular-nums; }
.ctr-bar { display:flex; align-items:center; justify-content:space-between; gap:10px; padding:12px 16px; background:var(--ctr-glass); backdrop-filter:blur(20px) saturate(180%); border-bottom:1px solid var(--ctr-border); flex-wrap:wrap; }
.ctr-seg { display:inline-flex; padding:2px; gap:2px; background:var(--ctr-fill); border-radius:10px; }
.ctr-seg button { border:0; background:transparent; color:var(--ctr-text-2); font-size:12px; font-weight:500; padding:4px 10px; border-radius:8px; cursor:pointer; }
.ctr-seg button[aria-selected="true"] { background:var(--ctr-surface); color:var(--ctr-text); box-shadow:0 1px 3px rgba(0,0,0,0.12); }
.ctr-btn { border:0; border-radius:9999px; font-size:12px; font-weight:500; padding:6px 13px; cursor:pointer; background:var(--ctr-fill); color:var(--ctr-text); }
.ctr-btn-primary { background:var(--ctr-blue); color:#fff; }
.ctr-body { flex:1; overflow-y:auto; padding:14px 16px; display:flex; flex-direction:column; gap:12px; }
.ctr-bento { display:grid; grid-template-columns:repeat(auto-fit,minmax(135px,1fr)); gap:10px; }
.ctr-card { background:var(--ctr-surface); border:1px solid var(--ctr-border); border-radius:14px; padding:13px 15px; }
.ctr-kpi-label { font-size:11px; color:var(--ctr-text-2); font-weight:500; }
.ctr-kpi-val { font-size:21px; font-weight:600; letter-spacing:-0.025em; margin-top:3px; }
.ctr-pill { display:inline-flex; align-items:center; gap:6px; padding:3px 9px; border-radius:9999px; font-size:11px; font-weight:600; border:1px solid var(--ctr-border); background:var(--ctr-fill); cursor:pointer; }
.ctr-badge { display:inline-flex; align-items:center; padding:2px 8px; border-radius:9999px; font-size:11px; font-weight:600; }
.ctr-area { width:100%; min-height:110px; box-sizing:border-box; background:var(--ctr-fill); border:1px solid transparent; border-radius:10px; padding:9px 11px; color:var(--ctr-text); font-family:var(--ctr-mono); font-size:12px; outline:none; resize:vertical; }
`;

    function ensureStyle() { if (typeof document !== "undefined" && !document.getElementById(STYLE_ID)) { const el = document.createElement("style"); el.id = STYLE_ID; el.textContent = CSS; document.head.appendChild(el); } }
    function GlyphIcon({ size = 18 }) {
      return h("svg", { width: size, height: size, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 1.75, strokeLinecap: "round", strokeLinejoin: "round" },
        h("path", { d: "M12 3L20 7L20 14L12 21L4 14L4 7L12 3M9 12L11 14L15 10" })
      );
    }
    async function apiFetch(route, opts = {}) { const res = await fetch(`${API_BASE}${route}`, { headers: { "Content-Type": "application/json", ...(opts.headers || {}) }, ...opts }); return res.json(); }
    class ErrorBoundary extends React.Component {
      constructor(props) { super(props); this.state = { error: null }; }
      static getDerivedStateFromError(error) { return { error }; }
      render() { return this.state.error ? h("div", { className: "ctr-root", style: { padding: 16 } }, String(this.state.error.message || this.state.error)) : this.props.children; }
    }

    function MainPanel({ defaultLang = "zh" }) {
      const [lang, setLang] = useState(defaultLang);
      const t = I18N[lang] || I18N.en;
      const [tab, setTab] = useState("audit");
      const [state, setState] = useState(null);
      const [scan, setScan] = useState(null);
      const [ifaceIn, setIfaceIn] = useState("domain=app.example.com upstream=127.0.0.1:8080 email=ops@example.com adminListen=127.0.0.1:2019 hstsMaxAge=31536000");
      const [gRes, setGRes] = useState(null);
      const [busy, setBusy] = useState(false);

      useEffect(() => { ensureStyle(); }, []);
      const refresh = useCallback(async () => { try { const r = await apiFetch("/state"); if (r?.ok) { setState(r); if (r.lastScan) setScan(r.lastScan); } } catch {} }, []);
      useEffect(() => { refresh(); }, [refresh]);

      async function runScan() { setBusy(true); try { const r = await apiFetch("/scan", { method: "POST", body: JSON.stringify({}) }); if (r?.ok) setScan(r); } finally { setBusy(false); } }
      async function genGuard() { setBusy(true); try { setGRes(await apiFetch("/generate", { method: "POST", body: JSON.stringify({ input: ifaceIn }) })); } finally { setBusy(false); } }

      return h("div", { className: "ctr-root" },
        h("div", { className: "ctr-bar" },
          h("div", { style: { display: "flex", alignItems: "center", gap: 10 } }, h(GlyphIcon, { size: 19 }),
            h("div", null, h("div", { style: { fontSize: 14, fontWeight: 600, letterSpacing: "-0.02em" } }, t.title), h("div", { style: { fontSize: 11, color: "var(--ctr-text-2)" } }, t.subtitle))
          ),
          h("div", { style: { display: "flex", alignItems: "center", gap: 8 } },
            h("div", { className: "ctr-seg" },
              h("button", { "aria-selected": tab === "audit", onClick: () => setTab("audit") }, t.auditTab),
              h("button", { "aria-selected": tab === "guard", onClick: () => setTab("guard") }, t.guardTab)
            ),
            h("button", { className: "ctr-btn", onClick: () => setLang(lang === "zh" ? "en" : "zh") }, lang === "zh" ? "EN" : "中文"),
            h("button", { className: "ctr-btn ctr-btn-primary", disabled: busy, onClick: runScan }, busy ? t.scanning : t.scanBtn)
          )
        ),
        h("div", { className: "ctr-body" },
          h("div", { className: "ctr-bento ctr-num" },
            h("div", { className: "ctr-card" }, h("div", { className: "ctr-kpi-label" }, t.filesScanned), h("div", { className: "ctr-kpi-val" }, scan?.filesScanned ?? 0)),
            h("div", { className: "ctr-card" }, h("div", { className: "ctr-kpi-label" }, t.hits), h("div", { className: "ctr-kpi-val", style: { color: (scan?.totalFindings || 0) > 0 ? "var(--ctr-red)" : "var(--ctr-green)" } }, scan?.totalFindings ?? 0)),
            h("div", { className: "ctr-card" }, h("div", { className: "ctr-kpi-label" }, t.critical), h("div", { className: "ctr-kpi-val", style: { color: (scan?.criticalCount || 0) > 0 ? "var(--ctr-red)" : "var(--ctr-text)" } }, scan?.criticalCount ?? 0)),
            h("div", { className: "ctr-card" }, h("div", { className: "ctr-kpi-label" }, t.liveAlerts), h("div", { className: "ctr-kpi-val" }, state?.liveAlerts?.length ?? 0))
          ),
          tab === "audit" && (!scan ? h("div", { className: "ctr-card", style: { color: "var(--ctr-text-2)", fontSize: 13 } }, t.noScan)
            : scan.totalFindings === 0 ? h("div", { className: "ctr-card", style: { color: "var(--ctr-green)", fontSize: 13, fontWeight: 500 } }, t.cleanMsg)
            : h("div", { style: { display: "flex", flexDirection: "column", gap: 8 } },
                ...scan.findings.slice(0, 60).map((f, idx) => h("div", { key: idx, className: "ctr-card" },
                  h("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center" } },
                    h("span", { style: { fontFamily: "var(--ctr-mono)", fontWeight: 600, fontSize: 12.5 } }, `${f.file}:${f.line}:${f.column}`),
                    h("span", { className: "ctr-badge", style: { background: "var(--ctr-red-tint)", color: "var(--ctr-red)" } }, `${f.severity} · ${f.ruleId}`)
                  ),
                  h("div", { style: { fontSize: 12, color: "var(--ctr-text-2)", marginTop: 4 } }, f.message),
                  h("div", { style: { fontSize: 11.5, color: "var(--ctr-green)", marginTop: 4 } }, f.fixHint)
                )))),
          tab === "guard" && h("div", { className: "ctr-card", style: { display: "flex", flexDirection: "column", gap: 10 } },
            h("textarea", { className: "ctr-area", value: ifaceIn, onChange: (e) => setIfaceIn(e.target.value) }),
            h("div", null, h("button", { className: "ctr-btn ctr-btn-primary", disabled: busy, onClick: genGuard }, t.genBtn)),
            gRes && h("pre", { style: { fontFamily: "var(--ctr-mono)", fontSize: 11.5, background: "var(--ctr-fill)", padding: "8px 10px", borderRadius: 10, margin: 0, overflowX: "auto" } }, gRes.code || JSON.stringify(gRes, null, 2))
          )
        )
      );
    }

    function HeaderPill({ onClick }) {
      const [scan, setScan] = useState(null);
      useEffect(() => { ensureStyle(); let a = true; const l = async () => { try { const r = await apiFetch("/state"); if (a && r?.ok) setScan(r.lastScan); } catch {} }; l(); const t = setInterval(l, 15000); return () => { a = false; clearInterval(t); }; }, []);
      const c = scan?.totalFindings ?? 0;
      return h("button", { className: "ctr-pill ctr-num", onClick, title: "Open Caddy TLS & Proxy Shield" },
        h("span", { style: { width: 7, height: 7, borderRadius: "50%", background: !scan ? "#8e8e93" : c > 0 ? "#ff3b30" : "#34c759", display: "inline-block" } }),
        h("span", null, scan ? `CADDY · ${c} risks` : "CADDY · Ready")
      );
    }

    function apply(ctx) {
      const lang = String(ctx?.locale?.current || (typeof navigator !== "undefined" ? navigator.language : "zh")).toLowerCase().startsWith("zh") ? "zh" : "en";
      const wrap = () => () => h(ErrorBoundary, null, h(MainPanel, { defaultLang: lang }));
      try {
        ctx.slots?.inject?.("main", function* () { yield ctx.slots.register({ name: "main", key: PANEL_ID }, wrap()); });
        ctx.slots?.inject?.("sidebar.panellist", () => ctx.slots.register({ name: "sidebar.panellist", id: PANEL_ID, order: 1273, label: () => "Caddy TLS & Proxy Shield" }, () => h(GlyphIcon, { size: 18 })));
      } catch {}
      try {
        ctx.effect?.(() => ctx.sidebarRightTabs?.register?.({
          id: SIDE_ID, kind: SIDE_ID, priority: "extension", title: () => "Caddy TLS & Proxy Shield",
          guide: [{ id: "ctrguide", order: 1263, title: () => "Caddy TLS & Proxy Shield", description: () => "Caddy Auto-HTTPS, Admin API Containment & Reverse-Proxy Header Shield" }],
        }), "dsh-caddy-tls-reverseproxy-shield: side tab");
        ctx.slots?.inject?.("sidebar.right.pane.tab", () => ctx.slots.register({ name: "sidebar.right.pane.tab", key: SIDE_ID }, wrap()));
        ctx.slots?.inject?.("conversation.session.header.utilities", () => ctx.slots.register({ name: "conversation.session.header.utilities", id: "dsh-caddy-tls-reverseproxy-shield-hdr", order: 1245 }, () =>
          h(HeaderPill, { onClick: () => ctx.sidebarRight?.open?.({ kind: SIDE_ID }) || ctx.layout?.openPanel?.(PANEL_ID) })
        ));
      } catch {}
    }

    return { apply, inject: ["slots", "locale", "sidebarRightTabs", "sidebarRight", "layout"] };
  },
});
