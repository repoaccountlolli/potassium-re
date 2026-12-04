# F55 — registry keys read — STATUS

COMPLETE 2026-11-29 (fork F55)

Deliverable: `2026-11-29-F55-registry.md`

## Headline

5 Reg APIs imported (XOR-C4'd Names @ 0x1804db1b0..0x1804db1f0). F19's "read-only" claim incomplete — **`RegCreateKeyExW` IS present** (write-capable).

Paths referenced: 6 strings, ALL **curl/mbedTLS/Schannel library internals** (`CurrentUser`, `CurrentService`, `Services`, `Users`, `CurrentUserGroupPolicy`, `Microsoft Unified Security Protocol Provider`). TLS protocol gating registry + cert-store context tags.

**Zero Roblox-, VM-, debugger-, user-state registry access at rest.** Potassium relies on Byfron posture, not host-env fingerprinting. Phase C implication: dropping curl+Schannel = zero reg access (stronger stealth than Potassium itself).
