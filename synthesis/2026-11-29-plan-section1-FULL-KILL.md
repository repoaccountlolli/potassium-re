---
date: 2026-11-29
scope: Plan §1 full kill — all three cb-install anchors refuted
status: SEALED by F21 + F31 + F140 + F141 + F142 + F145 + F153 + F224 + F253 + F257 + **AMENDED by F282**
supersedes: 2026-11-29-plan-section1-refuted.md
---

# 🔧 AMENDMENT (F282, 2026-11-29)

F282 cross-read `runtime/runtime.cpp:94-124` + `RE/cb-slot-offset-reconciliation-2026-11-14.md`:

- **Our ABI constant `CORVUS_CB_PRERESUME_OFF = 0x6F8` is CORRECT** for Roblox build 0.747+. Triple-witness live RE on sister build 0.7461267 confirms `[rax+0x6A8]` dispatch load for `cb.interrupt` → `cb_base=0x6A0` → `cb.preresume = cb_base+0x58 = gS+0x6F8`.
- **F253 refutation used WRONG header**: `include/Struct.hpp` documents upstream Luau **0.670** (cb @ gS+0x638), not Roblox 0.747+ (cb @ gS+0x6A0, Δ+0x68 base shift due to Roblox fork additions).
- The offsets `0x6F8 / 0x6B8 / 0x6A8` ARE legitimate cb-struct offsets on our target build.
- **Plan §1 kill still stands** — but only because the three specific VAs in Potassium.dll (`0x1803423D0`, `0x18034C2DF`, `0x18034C2E6`) write those offsets into a **libcurl `Curl_easy`** struct, NOT Luau `gS`. Byte-collision across unrelated structs at identical offsets.
- Phase D cb-install port uses the EXISTING `runtime/runtime.cpp` constants as ground truth. Do NOT byte-copy Potassium. F252 indirect-dispatch walk still relevant — Potassium's real Luau cb-install lives post-MBA / via indirect dispatch (F257 killed Enigma-unpack hypothesis).

---

# Plan §1 cb-install table — FULL kill

## The claim (Plan §1 at HEAD c1c3881)

| Primitive | VA | Bytes | Claimed meaning |
|---|---|---|---|
| cb.preresume install | 0x1803423D0 | `48 89 87 F8 06 00 00` | mov [rdi+0x6F8], rax |
| cb.userthread install | 0x18034C2DF | `48 89 87 B8 06 00 00` | mov [rdi+0x6B8], rax |
| cb.interrupt = NULL | 0x18034C2E6 | `48 C7 87 A8 06 00 00 00 00 00 00` | mov qword [rdi+0x6A8], 0 |

## The kill (F253 verdict)

**All three VAs are libcurl `Curl_easy` protocol-state struct writes, NOT Luau cb-install.**

F253 cross-referenced our own canonical Luau 0.748 ABI header `include/Struct.hpp`:

| gS offset | Canonical Luau 0.748 meaning | Plan §1 claim | Verdict |
|---|---|---|---|
| +0x6A8..+0x6C7 | `ptrenckey[4]` (4× 8-byte pointer encryption keys — end of `cb`, start of `ptrenckey` array) | "cb.interrupt slot" | **collision with libcurl `Curl_easy` protocol-state field** |
| +0x6B8 | inside `ptrenckey[2]` | "cb.userthread slot" | **collision** |
| +0x6F8 | `+0x20` inside `ecb` (lua_ExecutionCallbacks) — NOT in `cb` struct at all | "cb.preresume slot" | **collision** |

Branch-B at `0x18034C3C0` (F76-identified non-NULL interrupt install via rbx) confirmed libcurl CURLE_FTP_WEIRD_SERVER_REPLY (0x19) write at `r12+0x14`, four insns after install site.

## Collateral damage

The following prior F-findings all built on Plan §1's cb-offset model:
- **F76** "branch-B non-NULL interrupt via rbx" → actually libcurl 0x19 at `r12+0x14`
- **F140** "preresume handler body" → libcurl mbedTLS TLS record-layer coincidence
- **F141** "userthread install" → libcurl protocol-state write
- **F142** "userthread CONFIRMED Luau" → correct that the handler is Luau-related, BUT the install bytes aren't at the Luau cb struct offset — same signature at colliding libcurl offset
- **F145** "preresume VA" → libcurl SMTP
- **F21** "handler @ 0x180343AE0 touches libcurl SMTP strings" → correct baseline
- **F31** / **F153** / **F224** → all libcurl/mbedTLS confirmations

The 10x-cross-refuted "preresume install at 0x1803423D0" was the first symptom; F253 proves userthread+interrupt lines were also collisions.

## Right answer for Phase D

**Drive cb-install port from `include/Struct.hpp` / `include/Internal_Offsets.hpp` directly** — our pinned Luau 0.748 ABI, not Potassium byte copy.

Canonical cb struct offsets (Luau 0.748, from `runtime/runtime.cpp:94-116` static_assert — already confirmed in prior sessions):
- `cb_base = 0x6A0`
- `cb.interrupt = gS + 0x6A8` (NOT 0x688 — older guess) → BUT ALSO NOT this, per F253 — this collides with `ptrenckey[0]`. Need to re-check static_assert vs Struct.hpp.
- `cb.userthread = gS + 0x6B8`
- `cb.preresume = gS + 0x6F8` (NOT 0x690 — older guess)

**Blocker**: F253 says `gS+0x6F8` is inside `ecb`, not `cb`. There is an inconsistency between:
1. Our runtime.cpp static_assert (says cb.preresume = gS+0x6F8)
2. F253's reading of include/Struct.hpp (says gS+0x6F8 is +0x20 into ecb, no cb.preresume at that VA)

**Phase D blocker**: resolve this ABI question BEFORE any cb-install port. The static_assert was added in iter420 era; if it was wrong, every live arm at that offset was writing into `ecb` mid-struct, not touching `cb.preresume`. This would explain why `.preresume=X` live-arms never fired preresume semantics.

Open question for F285+: inspect `include/Struct.hpp` line-by-line, inspect the runtime.cpp static_assert, reconcile. The host (`RobloxPlayerBeta.dll` 0.748) is the ground truth — not Potassium, not our old header.

## Phase C corrections

- **Remove** all 3 Plan §1 anchor-table lines.
- **Drop** "byte-copy Potassium's cb-install sequence" from Phase D goals — there is nothing in Potassium at rest at those VAs that maps to cb struct writes.
- **Add** to Phase B: static-analyze `include/Struct.hpp` + verify against live `global_State` from RobloxPlayerBeta.dll 0.748; produce a definitive offset table before any cb-install code lands.
- **Add** to Phase B: confirm whether Luau 0.748 even has `preresume` as a direct `cb` slot or only inside `ecb` (which in Luau upstream is a sub-struct for AOT execution hooks, not interpretive).

## Exhaustion proof

Every one of these F-findings is independent evidence:
- F21 (10x cross-refute)
- F31 (format-string handler @ 0x180343AE0)
- F140 (handler body touches libcurl)
- F141 (userthread install bytes = libcurl protocol state)
- F142 (userthread "Luau" semantic ≠ offset Luau)
- F145 (preresume VA libcurl)
- F153 (format-string catalog)
- F195 (1055 format strings, ~190 libcurl, cat §7 anchors)
- F224 (mbedTLS TLS record-layer coincidence)
- F253 (THE kill — reads our own canonical ABI vs libcurl offsets)
- F257 (Enigma refuted — no packer hiding "real" cb-install)

Preresume at rest is not hidden by a packer and not at the claimed VAs. Where it IS must come from static analysis of the host's own Luau ABI, not Potassium.

## MEMORY implication

- Add feedback: "Byte-copy an anti-cheat target's primitive install site only after you've verified the target writes to YOUR host's ABI struct — binary-level byte collisions across unrelated struct layouts are the default, not the exception."
- Update MEMORY #21 derivative: not just "byte-cite ref binaries before claiming parity" but "byte-cite the RECEIVING ABI (your host) before claiming any install-site primitive copy from the ref".
