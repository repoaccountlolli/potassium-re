# F42 ixws URLs — STATUS

COMPLETE 2026-11-29.

Final deliverable: `2026-11-29-F42-ixws-urls.md` (same folder).

Result: **Zero `ws://`/`wss://` strings at rest, plain or XOR-C4'd**. 6 URL-shaped hits = 3× libcurl doc templates (`curl.se/docs/*`), 1× ambiguous `github.com/dharma...` fragment (likely error-template remnant), 2× scheme-prefix templates (`https://`/`http://`) inside libcurl's `Curl_handler` protocol dispatch table. Potassium's WebSocket targets are set at runtime, not baked in.
