---
date: 2026-11-29
scope: F245 TLS callback body walk
status: IN_PROGRESS
parent-ref: F241 confirmed TLS AddressOfCallBacks = 0x1803F3418 non-zero
---

# F245 — TLS callback body walk

Starting: open Potassium.dll, read callback pointer list at `0x1803F3418`, walk each callback body, report per F245 directive (a)-(e).
