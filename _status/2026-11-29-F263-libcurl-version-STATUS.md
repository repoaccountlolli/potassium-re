DONE — F263 libcurl version pinned to 8.13.0-DEV + feature set byte-cited.

Final: 2026-11-29-F263-libcurl-version.md
Headline: libcurl 8.13.0-DEV (3 XOR-C4 cites: 0x00405057, 0x004050CF, 0x004050FF).
TLS dual-stack: schannel + mbedtls.
Protocols linked: HTTP/1.0/1.1/2/3, FTP, TFTP, SMTP, DICT, MQTT, LDAP, websockets.
Absent: IMAP, POP3, SFTP, SCP, nghttp2/3 symbols, libpsl, libidn, c-ares, brotli, zstd, OpenSSL, GnuTLS.
Build-time negatives confirmed via "libcurl lacks IDN support" + "libcurl is built without the HTTPS-proxy support".
