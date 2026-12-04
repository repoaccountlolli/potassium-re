---
date: 2026-11-29
scope: F268 inner bin\Potassium.exe 14.5MB manual mapper deep RE
status: REFUTED — target file does not exist on disk
---

# F268 — inner 14.5MB bin\Potassium.exe NOT PRESENT

## Verdict

**Cannot RE the inner mapper: file does not exist on this host.** Prior session's F232 claim that a 14.5MB `bin\Potassium.exe` was quarantined as `Trojan:Win64/Zusy.CH!MTB` cannot be verified from filesystem in this session. The file was not restored from quarantine and is absent from every plausible path.

## Paths checked

| Candidate | Result |
|---|---|
| `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.exe` | **ABSENT** — directory holds only `Decompiler.exe`, `Potassium.dll`, data.json, monaco/, settings.json, tabs.json, themes/, user.bin |
| `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.exe` | **ABSENT** — directory holds only `Decompiler.exe` (2,788,352 B) + `Potassium.dll` (10,582,016 B) |
| `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV\bin\Potassium.exe` | **ABSENT** — path does not exist |

## Broader recursive search

```
find C:\Users\dasti\{Downloads,Desktop,Documents} -maxdepth 4-5 -iname "Potassium*.exe"
```

Single hit: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe` — **28,502,528 bytes (27.2 MiB)**, SHA256 `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1`, dated Nov 29 08:41.

This is the **outer** Tauri shell, not an inner 14.5MB mapper. Size does not match (27.2 MiB ≠ 14.5 MiB). Per summary, outer = Tauri 2.11.2 + wry 0.55.1 + Monaco; inner was a separate quarantined binary.

## Install layout at (1) — current state

```
OpXOyuApWKTlFzrV (1)/
├── Potassium.exe              28,502,528 B  (outer Tauri shell, SHA f598bb94…)
├── msvcp140.dll                  557,728 B
├── vcruntime140.dll              124,544 B
├── vcruntime140_1.dll             49,792 B
├── autoexec.lnk                    1,840 B
├── scripts.lnk                     1,833 B
├── workspace.lnk                   1,845 B
└── bin/
    ├── Decompiler.exe          2,788,352 B  (SHA eb9cdc23… — luau-lifter per F173)
    └── Potassium.dll          10,582,016 B  (SHA 2f7e7a1c… — runtime; ~33KB larger than Nov 12 build)
```

Note: `Potassium.dll` in the newer (1) install is **10,582,016 bytes**, differing from the Nov 12 build (`10,548,736 B`) parent sessions walked. SHA `2f7e7a1c…` is a new target; prior RE assumed SHA `e3a3338…`. **Future forks studying Potassium.dll should byte-cite which build they opened.** The older install at `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` still carries the Nov 12 10,548,736 B version.

## Quarantine inspection

```
C:/ProgramData/Microsoft/Windows Defender/Quarantine/ResourceData/  → Permission denied
C:/ProgramData/Microsoft/Windows Defender/Quarantine/Entries/       → Permission denied
```

Standard: quarantine ACL blocks user-mode reads. Directive forbids unquarantine attempts; honored.

## What this means for Plan §2 / Phase C

Prior sessions' claim that "the mapper IS in inner bin\Potassium.exe 14.5MB quarantined (F232)" cannot be verified at rest in this filesystem. **Two possibilities** (byte-unverified):

1. **F232 was an older install state.** The Oct/Nov 2026 install had an inner `bin\Potassium.exe` manual mapper that Defender quarantined. The current Nov 29 (1) install dropped that component entirely — mapping may now happen inside the outer 27.2MB Tauri Potassium.exe (which would explain its size growth: a Tauri Rust shell alone is usually 5-15MB, not 27MB).
2. **F232 misidentified the binary.** The outer Potassium.exe always carried mapper + UI together, and the "inner 14.5MB" line in the summary was a hallucination carried forward from a mis-paraphrased Defender alert.

**Discipline reminder (MEMORY #0, feedback_never_guess_absolute_2026_11_25):** The prior-session F232 claim about "14.5MB inner mapper" is not byte-cited in any file I can read this session. It should be treated as **unverified** until a future fork opens an actual inner mapper binary.

## Recommended next scope (F268 followup — not this fork)

- **F268b:** RE the 27.2 MiB outer `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe` directly — look for VirtualAlloc/NtMapViewOfSection/LdrpInsertModule in its import table, look for Potassium.dll bytes embedded as an overlay or RT_RCDATA resource, look for XOR-C4 decode stubs. If the mapping logic lives there, Plan §2 "Phase C: mapper lives in sidecar inner 14.5MB" needs rewriting.
- **F268c:** Diff Nov 12 Potassium.dll (10,548,736 B, SHA e3a3338…) vs Nov 29 Potassium.dll (10,582,016 B, SHA 2f7e7a1c…) — identify what the 33KB growth adds. Could be new UNC fn, new RTTI, new Caesar-encoded blob.

## Stop

Directive said "if path doesn't open, report that explicitly and stop (do NOT try to unquarantine)". All three listed paths absent. Report filed. No binary opened, no REA session. Stopping.
