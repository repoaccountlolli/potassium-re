# F98 — env-var reads STATUS

**DONE** — final written to `2026-11-29-F98-env-vars.md`.

Headline: 2 env APIs (`GetEnvironmentVariableA`, `getenv`); env vars read = `HOME`, `USERPROFILE`, `CURL_SSL_BACKEND`, `http_proxy`, `no_proxy`/`NO_PROXY`, `all_proxy`/`ALL_PROXY`, plus runtime `<scheme>_proxy` sprintf. **ALL env reads originate inside statically-linked libcurl** (confirmed by verbatim debug string `"Uses proxy env variable %s == '%s'"` @ `0x1803fff40` XOR-C4). F15's `AUTH=` "env-prefix" claim is wrong — it's SMTP/IMAP SASL (`AUTH=+LOGIN`, byte-cited).
