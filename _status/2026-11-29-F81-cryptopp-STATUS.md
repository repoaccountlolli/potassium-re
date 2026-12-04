# F81 STATUS

COMPLETE 2026-11-29.
Scope: Caesar+5 RTTI decode for CryptoPP classes in Potassium.dll.
Deliverable: `2026-11-29-F81-cryptopp.md` — 31 RTTI strings decoded, grouped by subsystem, byte-cited to evidence_id `ev_111946f1899b92cac78f3dc992303d79ef5c1c4c34182c40f6ad7d32007dbf64`.
Headline: CryptoPP surface in Potassium = asymmetric PK path (PK_Encryptor + TrapdoorFunction + Integer + ECPPoint + BERDecode) — license-verification / signed-command shape, NOT bulk-data symmetric. AES/SHA/HMAC/RSA concrete classes absent from RTTI (devirtualized or ride mbedTLS via F07).
