---
fork: F155
status: COMPLETE
date: 2026-11-29
scope: CryptoPP class catalog (Caesar+5 RTTI full inventory + algorithm breakdown)
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll (SHA256 e3a3338...)
deliverables:
  - 2026-11-29-F155-cryptopp-catalog.md (analysis, buckets, Phase C recipe)
  - 2026-11-29-F155-cryptopp-catalog.json (269-entry sidecar, VA + ciphertext + plaintext + len)
---

269 CryptoPP TypeDescriptor records in .data, Caesar+5 decoded. Full algorithm fan:
AES (Rijndael) + all 6 modes (CBC/CFB/CTR/OFB/ECB/GCM) + MD5/SHA-1/SHA-224/SHA-256/SHA-384/SHA-512 + SHA3-224/256/384/512 + HMAC for all 10 hashes + RSA-OAEP-SHA256-MGF1 + X509 BER/DER parse + Base64/Hex codecs + ClassNullRNG.

Absent: ECDSA, DH, ChaCha20, PBKDF2/HKDF, CCM/EAX/Poly1305, alt block ciphers, OS entropy.

Phase C recipe: prefer mbedTLS over CryptoPP for smaller YARA surface (Option B); Option A = link CryptoPP + Caesar+5 post-link obfuscation pass.

No commits. Binary closed.
