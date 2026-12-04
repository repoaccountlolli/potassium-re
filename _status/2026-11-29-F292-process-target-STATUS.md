---
date: 2026-11-29
scope: F292 — process-target enumeration + injection-host string catalog
status: DONE
---

# F292 status

## Targets opened

| Label | Path | Size | SHA256 |
|---|---|---|---|
| DLL-A (old, F-series baseline) | `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` | 10,548,736 | (computing) |
| DLL-B (new, +33KB) | `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.dll` | 10,582,016 | (computing) |
| EXE-outer (Tauri 28.5MB) | `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe` | 28,502,528 | (computing) |

Note: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\Potassium.exe` does **NOT exist** — only the DLL is present under that path. The outer Tauri EXE lives only in the `(1)\` install.

Scope: find every process-target hint (RobloxPlayerBeta.exe names, injection APIs, process-enum APIs, path leaks), classify per-binary, verdict on injection vector.
