# F44 — CA certificates / trusted roots — STATUS

DONE

Scope: search Potassium.dll for embedded CA certs (DER + PEM + issuer names).

**Verdict**: ONE embedded X.509 certificate — Google Trust Services LLC intermediate "WE1", signed by GTS Root R4 (ECDSA P-384 / P-256, validity 2023-12-13 → 2029-02-20). Lives at .rdata file offset 0x485131–0x485560, XOR-C4 obfuscated. No CA bundle (no Mozilla cacert.pem); all other PEM markers are mbedtls format-string templates (empty between BEGIN/END). No raw DER certs anywhere. Phase C does NOT need a CA bundle primitive — single mbedtls_x509_crt_parse on one XOR-C4'd PEM blob matches posture.
