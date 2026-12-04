---
date: 2026-11-29
scope: F224 preresume handler return path
status: DONE
---

## Headline

**RETRACTION.** Plan §1 cb-install VAs are a Luau-offset / libcurl+mbedTLS-offset coincidence — no Luau preresume handler lives at those sites. F31/F153 sealed the libcurl half; this fork walked and seals the mbedTLS half (FUN_18034bb50 is a TLS record-layer state machine with +0x6A0..+0x6C0 as rx buffer fields, not Luau cb slots).

See `2026-11-29-F224-preresume-return.md` for byte-cites, Plan §1 correction table, and follow-up hypotheses (vtable-store cb-install vs no cb-install).
