# F48 STATUS — expiration date logic + trial mode

STARTED 2026-11-29. Scope: time API call sites + XOR-C4 trial/expired strings + date comparison constants in Potassium.dll (SHA-size 10,548,736).

Status: **DONE**.

Verdict: No local trial/expiration logic at rest. All "expired"/"days" XOR-C4 hits decode to mbedTLS / CryptoPP crypto validation strings (SSL session ticket, PKCS #7 cert date, TLS 1.3 ticket age). GetSystemTimeAsFileTime present only as IAT lazy-name (used by CRT /GS cookie init). Trial check likely server-side (libcurl stack present) or inside 64 KB encrypted `.rdata` blob @ `0x470000` (F09) or in loader.exe.

Full report: `2026-11-29-F48-expiration.md`.
