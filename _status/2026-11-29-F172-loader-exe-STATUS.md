# F172 STATUS — loader.exe discovery + PE overview

**Status:** DONE
**Started:** 2026-11-29
**Finished:** 2026-11-29
**Scope:** Glob .exe under `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\`, pick launcher, full PE overview, byte-cite.
**Result:** `2026-11-29-F172-loader-exe.md`

**Headline finding:** Potassium ships TWO `Potassium.exe` binaries, both in `Downloads\OpXOyuApWKTlFzrV (1)\`. Canonical install has NEITHER. Outer `Potassium.exe` 28.5 MB (SHA `F598BB94...`) opened and fully characterized: Tauri/WebView2 GUI launcher, 6 sections, 28 DLLs, 517 APIs, imphash `f74d89b5b630e867387f7f9e4c5b1454`, imagebase `0x140000000`, entry RVA `0xE673A0`, file timestamp 2026-11-18 23:47:07 UTC. Does **NOT** embed Potassium.dll as a PE resource (resources = 113 KB icons+manifest+version only). Contains a 6.17 MB high-entropy opaque blob at file offset `0xEA2000` inside `.rdata` (most likely Tauri web-UI bundle, not an embedded .dll). Inner `bin/Potassium.exe` 14.5 MB **Defender-quarantined** — PE overview blocked; is prime suspect for F11's XOR-0xC4 decryptor + manual-mapper.
