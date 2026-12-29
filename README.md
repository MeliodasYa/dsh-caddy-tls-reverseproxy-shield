# dsh-caddy-tls-reverseproxy-shield

Zero-token Caddy TLS & reverse_proxy security auditor: flags auto_https off or plaintext http:// sites, tls_insecure_skip_verify upstreams, publicly bound :2019 admin APIs, legacy TLS 1.0/1.1 or RC4/3DES ciphers, and 0.0.0.0/0 trusted_proxies or missing HSTS/security headers.

Built for **DeepSeek Harness (`dsh`)**: zero npm dependencies, zero LLM tokens, owner-only API routes.

## Agent tools

- `caddy_tls_reverseproxy_shield_scan`: Scan Caddyfile, .caddy, and Caddy JSON configs for disabled auto_https, upstream tls_insecure_skip_verify, public admin API, weak TLS protocols, and wildcard trusted_proxies or missing HSTS headers.
- `caddy_tls_reverseproxy_shield_generate_caddyfile`: Generate hardened Caddyfile from 'domain=app.example.com upstream=127.0.0.1:8080 email=ops@example.com adminListen=127.0.0.1:2019 hstsMaxAge=31536000'.

## Develop

```bash
npm run check
```

## License

MIT
