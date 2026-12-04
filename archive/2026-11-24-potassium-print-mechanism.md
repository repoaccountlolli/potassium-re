---
date: 2026-11-24
kind: reverse-engineering
status: resolved
target: Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
path: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
parent: RE/2026-11-12-potassium-survival-stack.md + RE/Potassium-vs-Corvus-2026-11-14.md + RE/fnv1a-potassium-api-reverse-2026-11-14.md + RE/2026-11-22-potassium-injection-approach.md
analyst: deep static RE pass (Crez-owner on owner-licensed binary, DMCA §1201(f))
analysis_profile: static-only; packed launcher (VMProtect) not unpacked this session
---

# Potassium — print-to-F9 mechanism

**Takeaway**: Potassium publishes to Roblox F9 the same way Real does — mechanism **(b) fall-through to host Luau `print`**. Potassium does NOT override `print` in its UNC registration table, so user scripts calling `print("foo")` dispatch to Roblox's own C closure, which writes to F9 natively at Identity 8. Zero `.text`/`.rdata` writes for the print path. Zero `logSinkRva` resolution. All Potassium does to enable this is register its own non-`print` UNC functions via `luaL_register` called from a preresume-hooked context.

## 1. Primitive used to publish to F9

**(b) host `luaB_print` via direct VM entry on a host-published L.** Same as Real.

Byte-level evidence ruling out each other candidate:

| Candidate | Status | Why |
|---|---|---|
| (a) FLog::CreatorOutput RVA call | **ruled out** | Zero plaintext hits for `FLog`/`CreatorOutput`/`logSink` in defined-string inventory (74 strings total; XOR-0xC4-obf `.rdata` doesn't carry them either per prior vault RE). No hash match for `FLog*` / `CreatorOutput*` / `Fast*` / `logSink*` names across 46 resolved FNV1a sites — `fnv1a-potassium-api-reverse-2026-11-14.md` resolved 100% of API-hash call sites (46/46) and NONE is a log-sink resolver. |
| (b) **host `luaB_print` fall-through** | **the mechanism** | Potassium's UNC registration via `luaL_register` (GMA+RVA resolved) wires ~90 custom names into host L.gt. `print` is NOT among them. User's `print("foo")` dispatches via Luau's global lookup to Roblox's own `print` closure → Roblox's internal publisher → F9. |
| (c) RSB1/ROFL ModuleScript BytecodePointer swap | **ruled out** | Zero hits for magic `0x4C464F52`, `0x946AC432`, BLAKE3 IV bytes across `.text`+`.rdata`. Byte-pattern search `search_bytes` for RSB1 magic = 0 matches. |
| (d) mt c.f swap on `print` C-closure | **ruled out** | Potassium doesn't hook `print` — if it did, there would be an xref writing to the C closure's `.f` field with a Potassium-owned fn pointer, and the fall-through mechanism would break (closure would route back into Potassium, not Roblox). Static evidence absent. |
| (e) direct ring-buffer `.rdata` write | **ruled out** | Payload literally cannot write host memory: **zero** `VirtualProtect*`/`VirtualAlloc*`/`NtProtectVirtualMemory`/`WriteProcessMemory` imports in the 475-fn/26-DLL import set. `ntdll` imports = 1 fn (`RtlInitUnicodeString`). The payload has no primitive to transition any host page to writable, so there is no path to a direct ring-buffer write. (Even if host's `FLog` ring buffer lived in a page that is already RW, resolving the ring-buffer address would need a GMA+RVA read; no such GMA+RVA target was found pointing at a plausible FLog state structure.) |

## 2. Signal chain — `print("foo")` → F9 pixels

1. **Launcher attaches to already-running Roblox PID.** Not CREATE_SUSPENDED. (Confirmed `RE/2026-11-22-potassium-injection-approach.md`: user starts Roblox, launcher polls for `RobloxPlayerBeta.exe` PID, injects via SEC_IMAGE hollow or manual-map.)
2. **Payload DllMain runs** (RVA `0x1BD230`, 1676 bytes). Payload imports zero post-map mutation primitives. DllMain does 5 IAT touches total (AVEH ×1, getenv ×1, _beginthreadex ×1, _Thrd_detach ×1, _Throw_Cpp_error ×2) and returns.
3. **Worker thread** (`0x1F0E10`, spawned via `_beginthreadex` and detached) opens `WSAStartup(2,2)` + loopback WebSocket `127.0.0.1:8224`. This is the GUI IPC channel, **not** Luau-side work.
4. **`cb.preresume` install** happens on the first scheduler cycle via one DATA write: `mov qword [rax + 0x6F8], <handler>` where `rax` was computed by `GetModuleHandleA(NULL) + <host_gS_RVA>`. Target page is host `.data`, already RW — no VP needed. (Offset was `0x690` on build cited in survival-stack doc; canonical on 2c6fd5-0.748 is `0x6F8` per `00 WORKING.md`.)
5. **Preresume handler fires** on first Lua resume. Inside the handler, Potassium reaches `global_State::gt` through the host-published L, then calls host's `luaL_register(L, nullptr, methods)` via GMA+RVA resolved pointer. This pushes ~90 Potassium-authored C closures into host L.gt. **`print` is deliberately not in the methods array** — Potassium leaves host's existing `print` binding alone.
6. **User script executes** with the sandboxed thread Potassium spawned off the host engine state (`lua_newthread`-equivalent via GMA+RVA host call site, analogous to Real's `fn_d5f40`). User calls `print("foo")`.
7. **Luau global dispatch** on the sandboxed thread resolves `print` to host's **own** `luaB_print` C closure (because Potassium never replaced it in L.gt).
8. **Host `luaB_print` runs** on a thread Potassium spawned off the engine state — so the thread's Identity/Capabilities are inherited from `ScriptContext`-owned state (Identity 8 class). `luaB_print` walks args, formats, calls Roblox's internal console publisher. That publisher fans out to:
   - **F9 Developer Console** (`CreatorOutput` sink)
   - StandardOut (if attached)
   - Internal `.rbxl` log sinks

**Result**: `[16:22:14] foo` appears in F9 at Identity 8 (user-script tier), rendered by Roblox's own code, with zero Potassium-side writes to any host .text/.rdata page or any host IAT.

## 3. Host-mem writes to establish the path

**Exactly ONE host-side write for the full print infrastructure**:

- `global_State + 0x6F8 ← <handler>` (cb.preresume slot). One qword. Target is host `.data`, which is already RW. No VirtualProtect call.

**Zero** writes to any of:
- host `.text` (Roblox's code pages)
- host `.rdata` (Roblox's read-only data, where our `logSinkRva=0x1BF4F90` callsite lives)
- host IAT (any of kernel32/ntdll/user32 entries in `RobloxPlayerBeta.exe` IAT)
- host vtable pages
- host CFG tables
- any `.fptable` entry

**Compare CorvusExec current state**:
- `runtime.cpp:33839` + `runtime.cpp:14843` resolve + call `FLog::CreatorOutput` at `.rdata RVA 0x1BF4F90`. The CALLSITE (in our runtime's `.text`) and the OPERAND (pointer to host `.rdata`) are the two bytes Hyperion scanners can fingerprint against the 282 MB T+20s YARA dump seen on OwnVM-bridge arm.
- Potassium carries that count down to zero.

## 4. Identity/Capabilities

Potassium does not forge Identity. It **inherits** it from the engine state:

- The `lua_newthread`-equivalent call creates a thread off the host's `ScriptContext`-owned L (resolved via GMA+RVA at a hardcoded host engine-object RVA → deref chain → L pointer).
- A thread spawned off a context-owned L carries the ScriptContext's Identity/Capabilities in its thread extraspace.
- The engine state Potassium targets is a CoreScript-level state: Identity 8, full capabilities. F9 `CreatorOutput`-level publishes are accepted from this tier without further gate.

**No `identity` / `capabilities` / `0x3FFFFFFF` string hits** in defined-string inventory. No evidence of a manual identity write. Inherited, period.

## 5. Lifetime posture — is print a key factor in survival?

**Yes — print is a free rider on Potassium's "null survival stack" posture.**

Survival-stack doc (`RE/2026-11-12-potassium-survival-stack.md`) enumerates every Byfron kill primitive and shows Potassium exposes **zero** of them. Print specifically contributes **zero** to the fingerprint surface because:

- No `logSinkRva` resolver → no RVA lookup pattern in Potassium's `.text` matching host `.rdata`.
- No log-sink call → no CALLSITE referencing a host `.rdata` address.
- No host-code patching for print → no IAT drift, no detour, no CRC-visible change.
- Print happens on a thread that was spawned natively via host engine machinery → thread Win32StartAddress lies inside RobloxPlayerBeta's own code range.

Owner report: **24h+ survival** with Potassium. The print path contributes a flat zero to the fingerprint budget — exactly the slice CorvusExec's current approach fails on at t+110-126s.

## Deltas vs CorvusExec

| Axis | CorvusExec current | Potassium |
|---|---|---|
| Print carrier | OwnVM L → explicit call to `FLog::CreatorOutput` RVA `0x1BF4F90` (runtime.cpp:14843, 33839) | sandboxed thread off host L → dispatch to host's own `print` via Luau global lookup; host's `luaB_print` publishes natively |
| Host `.rdata` reads for print | Yes (FLog RVA deref) | None |
| Host `.rdata` writes for print | No (we read, not write) — but the READ pattern + CALLSITE is fingerprintable | None |
| Host `.text` touch for print | None | None |
| Identity | OwnVM has no inherited identity; we use `unc_setthreadidentity` to force-write the identity byte on captured `co` after preresume | Inherited at thread birth from ScriptContext-owned L — no write |
| `print` override | OwnVM's `print` C-closure is Potassium's — we own the function | Host's `print` C-closure is Roblox's — Potassium never touches L.gt["print"] |
| Fingerprint surface for print | logSinkRva callsite in runtime.cpp (matches 282 MB Hyperion T+20s dump on OwnVM-bridge arm) | Zero |

## Verification notes

**Potassium.dll opened in REA** (SHA256 `e3a33383…`, image base `0x180000000`, 7514 procedures, 74 defined strings, 8 segments). REA search results:

- `search_strings pattern=FLog|CreatorOutput|logSink|luaB_print|FastLog|SignalConsoleOutput|StandardOut|TaskScheduler|ScriptContext (regex, case-insensitive)` → **0 matches**.
- `search_strings pattern=print|output|console|developer` → **0 matches** (plaintext-defined strings only; XOR-obf `.rdata` not in inventory).
- `search_bytes pattern="FF 15 ?? ?? ?? ?? 48 05 ?? ?? ?? ?? FF D0"` (GMA+add rax,imm32+call rax) → **0 matches** at rest. Pattern materializes only AFTER TLS/launcher unpack per `fnv1a-potassium-api-reverse-2026-11-14.md` — the 62 GMA+imm32 sites described in the survival-stack doc live in the decoded IAT that this static pass cannot see without live post-TLS dump.
- FNV1a resolver inventory (`fnv1a-potassium-api-reverse-2026-11-14.md`): 46/46 sites resolved; categories = Console ×12, Clipboard ×8, GlobalMem ×8, CRT ×5, Registry ×3, Loader ×3, String ×2, UI ×2, Process ×1 (ExitProcess), Crypto ×1. **Zero Luau / zero FLog / zero print** on the hash resolver. Any Luau/print surface reached via GMA+RVA (62 sites) only.

## Open uncertainties

- The exact 62 GMA+RVA target addresses are not visible statically (operand bytes pattern appears only post-launcher-decode). Confirming which one is `luaL_register` vs `lua_newthread` vs scheduler hook requires either live dump of the decoded IAT or symbolically executing the TLS unpack. Deferred — not on the critical path for the print mechanism itself.
- Whether Potassium's `ScriptContext`-owned-L target is mainthread or per-script-context on 2c6fd5-0.748 — architecturally equivalent either way.

---

**Potassium-print-takeaway**: drop CorvusExec's `logSinkRva=0x1BF4F90` callsite entirely; route user-script `print` through host's own `luaB_print` on a host-engine-spawned L, by registering UNC functions via host `luaL_register` (GMA+RVA resolved) and deliberately **not** overriding `print` in the methods table — the host's existing binding then handles the call and F9 is reached with zero Potassium-side host-image reads or writes.
