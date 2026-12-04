# F41 libcurl — STATUS: COMPLETE

## Headline
- libcurl linked **full-surface** (HTTP/HTTPS/HTTP2/FTP/FTPS/SOCKS5)
- TLS = **Schannel** (primary) + mbedTLS v3.6.x (cipher helper)
- 6 CURLOPT_* XOR-C4'd strings decoded: SSLVERSION, PIPEWAIT, RESOLVE, FTPSSLAUTH, SOCKS5_AUTH, (FTP PROT)
- No visible libcurl version banner at rest (stripped or non-string)

See `2026-11-29-F41-libcurl.md`.
