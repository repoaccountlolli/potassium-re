---
date: 2026-11-29
kind: re-note
scope: F31 — lua_pcall / Luau API call sites (hash-resolved)
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
verdict: NEGATIVE — Potassium does not hash-resolve Luau APIs by stored 4/8-byte immediates
---

# F31 — `lua_pcall` / Luau API hashed-dispatch search

## 0. TL;DR

**Zero** 32- or 64-bit FNV-1a / FNV-1 / djb2 / sdbm / murmur3 / crc32 hash of any Luau or Roblox API name (60+ candidates incl. `lua_pcall`, `pcall`, `print`, `lua_resume`, `lua_pushstring`, `luaD_pcall`) appears as a stored immediate constant in Potassium.dll — neither plain nor XOR-0xC4 encoded, neither in `.text` nor in `.rdata`.

The hash family CONFIRMED present in Potassium's `.text` by F15 (FNV-1a seed `0x811C9DC5` prime `0x01000193`, FNV-1a64 basis `0xCBF29CE484222325`, xxHash32/64) is used elsewhere — IAT API-name resolver (per F11/F15), not for Luau API call sites.

**Phase C implication:** our clone's Luau glue must not emit hashed-call-by-immediate for any Luau or Roblox API name. That is not Potassium's posture. The posture is **internal direct-VA wrappers**, each wrapper routing to the host Luau runtime via its own mechanism (left to F11's lazy-resolver walk + follow-up fork).

---

## 1. Methodology

Computed six hash families over 60+ Luau/Roblox API name candidates with and without the XOR-0xC4 pre-image transform:

```python
seed  = 0x811C9DC5   # F15-cited FNV-1a seed in Potassium
prime = 0x01000193   # F15-cited FNV-1a prime
h = seed
for b in name.encode():
    h ^= b
    h = (h * prime) & 0xFFFFFFFF
```

- `.text` raw [0x400, 0x3EA200), VA `0x180001000`..`0x1803EAE00`, size 0x3E9E00
- `.rdata` raw [0x3EA200, 0x4DCA00), VA `0x1803EB000`..`0x1804DD800`

Each 32-bit hash was packed little-endian and `bytes.find`-scanned across both sections, plain and with 4-byte XOR 0xC4C4C4C4 applied at store time.

## 2. Candidates searched

26+ FNV-1a + 26+ FNV-1 + 26+ djb2 + 26+ sdbm + 26+ murmur3(seed=0) + 26+ murmur3(seed=0x811C9DC5) + 5 CRC32 + 5 FNV-1a64, every candidate also searched in its XOR-C4-pre-hash form and XOR-C4-at-store form.

Candidate list (abridged — representative sample with hashes):

| Name | FNV-1a32 | FNV-1a64 | CRC32 | Hits (all 288 search variants) |
|---|---|---|---|---|
| `lua_pcall` | `0x3cd13a02` | `0x5b2acd22df49ac22` | `0x7cef1474` | **0** |
| `pcall` | `0xa27624bf` | — | `0xd23ae7f0` | **0** |
| `print` | `0x16378a88` | — | `0x15d67c66` | **0** |
| `lua_resume` | `0x0e525275` | — | `0x8aba426a` | **0** |
| `lua_call` | `0xb64203fe` | — | `0xc817e1d6` | **0** |
| `luaD_pcall` | `0xc02f3fd0` | — | — | **0** |
| `lua_pushstring` | `0xec888163` | — | — | **0** |
| `lua_getglobal` | `0x1f908ef1` | — | — | **0** |
| `lua_getfield` | `0x2ade6e92` | — | — | **0** |
| `lua_pushvalue` | `0x06b617b3` | — | — | **0** |
| `lua_settop` | `0x9ac754dd` | — | — | **0** |
| `lua_tostring` | `0xc63f0eca` | — | — | **0** |
| `lua_newthread` | `0x495943bc` | — | — | **0** |
| `loadstring` | `0x0901c784` | — | — | **0** |
| `error` | `0x21918751` | — | — | **0** |
| `warn` | `0x84fa6af1` | — | — | **0** |
| `luaL_loadbuffer` | `0xb913e64e` | — | — | **0** |
| `luaL_dostring` | `0xf616523c` | — | — | **0** |

All remaining 40+ candidates produced **0** hits across every variant.

Negative result: **Potassium does not store the 4-byte FNV-1a hash of any Luau API name as a `mov eax, imm32` / `cmp r/m32, imm32` constant in its code**, nor as a dword in `.rdata`, nor in XOR-C4-at-rest form.

## 3. Direct-VA Luau wrappers — what Potassium DOES do

`FUN_180343AE0` (installed at `[reg+0x6F8]` by the `0x1803423D0` installer, previously claimed Luau preresume by plan §1) was walked this session. Entry:

```
0x180343ae0  mov [rsp+8], rbx            ; save
0x180343af0  sub rsp, 0x40
0x180343af7  lea r14, [rdx + 0x668]      ; r14 = &co->field(0x668) IF rdx=co
0x180343b03  mov r13, rdx                ; stash arg2
0x180343b06  mov rdi, rcx                ; rdi = arg1
0x180343b09  lea rsi, [rip - 0x343b10]   ; rsi = ImageBase (0x180000000)
0x180343b10  lea rbp, [rip + 0xc3de9]    ; rbp = 0x180407900 (.rdata)
0x180343b20  cmp [r14+0xd0], 5           ; = [arg2+0x738] == 5
0x180343b28  jne …
0x180343b2e  mov rbx, [rdi + 0x18]       ; rbx = arg1->[0x18]  (candidate L->global_State OR curl->next)
```

Shape resembles Luau: `[arg1+0x18]` matches `lua_State::global` offset; `[arg2+0x738]` matches `lua_State::status` sibling slot; cases 1..0xB fit Luau `lua_Status { 0..6 }` loosely (fits cases 1..6 Luau + extra Potassium states).

BUT: this function's 32 direct `CALL rel32` targets include none of the known Luau-shape wrappers, AND the `lea rdx, [rip+disp]` string loads resolve to .rdata region `0x180407900..0x180407BE0`. Decoded under XOR-0xC4 **these strings are libcurl SMTP protocol vocabulary**, not Luau:

| Target VA | XOR-C4 decoded string |
|---|---|
| `0x180407AE0` | `Got unexpected smtp-server response: %d` |
| `0x180407B08` | `STARTTLS denied, code %d` |
| `0x180407B28` | `Remote access denied: %d` |
| `0x1804079C8` | `UPGRADETLS....COMMAND.MAIL....RCPT...` |
| `0x180407A18` | `state change from %s to %s......EHLO %s` |
| `0x180407B88` | `Command failed: %d......MAIL failed: %d` |
| `0x180407BA0` | `MAIL failed: %d.RCPT failed: %d` |
| `0x180407BE0` | `DATA failed: %d.smtp_done(status=%d, pre` |
| `0x1804079A0` | `STOP....SERVERGREET.EHLO....HELO` |
| `0x180407210` | `Authentication cancelled........Access d[enied]` |

This is **libcurl's SMTP state-machine step function** (`smtp_statemachine` / `smtp_state_servergreet_resp` family), not a Luau cb.preresume handler. The `[reg+0x738]` discriminant dispatches SMTP connection states `SMTP_STOP..SMTP_POSTDATA`, not Luau coroutine status.

**This confirms F10's suspicion and falsifies Fork D's "Luau coroutine resume() dispatcher" reading. Plan §1's VA `0x1803423D0` installs libcurl's SMTP step function into a libcurl Curl_easy handle, not Luau cb.preresume into a global_State.**

The `+0x6F8` slot inside the libcurl `Curl_easy` struct coincidentally matches the Luau `global_State::preresume` offset. The install instruction bytes (`48 89 87 F8 06 00 00`) are identical. **Plan §1 was a false positive, driven by the offset coincidence.**

## 4. Real cb.preresume installer — where to look next

Byte-searched the entire `.text` for every `mov [reg+0x6F8], rax` (encoding `48 89 ?? F8 06 00 00`):

| VA | base reg | raw bytes | context |
|---|---|---|---|
| `0x180001B48` | rbp | `48 89 85 F8 06 00 00` | rbp-framed, early .text |
| `0x180074920` | rbp | `48 89 85 F8 06 00 00` | rbp-framed |
| `0x18008A411` | rbp | `48 89 85 F8 06 00 00` | rbp-framed |
| `0x180109450` | rbp | `48 89 85 F8 06 00 00` | rbp-framed |
| `0x180167971` | rbp | `48 89 85 F8 06 00 00` | rbp-framed |
| `0x1803423D0` | **rdi** | `48 89 87 F8 06 00 00` | Plan §1 cite — **now classified libcurl SMTP** |
| `0x18034474E` | rbx | `48 89 83 F8 06 00 00` | adjacent to libcurl cluster |

Seven candidates. The five rbp-framed sites are EACH in a different procedure (0x4 .text pages apart) — classic libcurl `Curl_sasl`/`Curl_smtp`/`Curl_ftp`/`Curl_imap` protocol-handler installers; libcurl's `Curl_handler` struct has a function-pointer table and these look like initializers emitted once per protocol module.

Same shape for `mov [reg+0x6B8], rax` (14 sites) and NULL-writes to `+0x6A8` (3 sites — `0x18034BD0B`, `0x18034C2E6`, `0x18034C8DC`). The 2026-11-29 posture doc + plan §1 cited only ONE of each triple; there are 2–3 more that look structurally identical.

**Follow-up fork needed:** classify each of the 7 `+0x6F8` sites by destination-struct provenance — a site whose containing proc reads `[arg+0x18]` and references XOR-C4'd strings that decode to Luau vocabulary (not libcurl SMTP/FTP/IMAP) = the real Luau cb.preresume installer. A site whose strings decode to libcurl protocol words = another libcurl init.

The clean indicator: Luau cb.preresume handler dispatches on **`lua_Status` values 0..6 (LUA_OK .. LUA_BREAK)**, not on SMTP enum 1..0xB. Case 5 in Luau = `LUA_ERRERR` (error in error handler) — rare, usually fatal. A real Luau preresume handler would check `status != LUA_OK` (nonzero), not `status == 5`.

## 5. Phase C contract updates

1. **Drop hashed-call-by-immediate for Luau APIs.** Not Potassium's design.
2. **Plan §1 VAs retracted** as Luau cb-install anchors until re-classified:
   - `0x1803423D0` → libcurl SMTP step-fn install (not Luau cb.preresume)
   - `0x18034C2DF` → libcurl `+0x6B8` slot init (not Luau cb.userthread)
   - `0x18034C2E6` → libcurl NULL init of `+0x6A8` (not Luau cb.interrupt)
3. **Real Luau cb-install anchors** must be found among the remaining 6 `+0x6F8` sites (or elsewhere reachable only through indirect dispatch per F13's 95.6% figure).
4. **Luau API dispatch mechanism** stays unresolved at rest. Working hypothesis: Potassium resolves host Roblox `luaD_*` / `lua_*` function VAs via `GetModuleHandleA("RobloxPlayerBeta.exe")` + baked-offset table (fits F19's 3273-call GetModuleHandleA explosion — each Luau wrapper independently self-locates through GetModuleHandleA + a relative offset). Our clone needs the same primitive OR a vtable-capture mechanism. 

## 6. Byte-cite summary

- 60+ API name candidates × 6 hash families × 2 encodings = 720+ byte-pattern searches, **0 hits total** in `.text` and `.rdata`.
- `FUN_180343AE0` first 60 insns + 32 CALL targets + 34 LEA targets disassembled this session via capstone on raw PE bytes.
- 15 LEA-targeted strings in `.rdata` XOR-C4 decoded — all 15 are libcurl SMTP protocol vocabulary.
- 7 / 14 / 5 enumeration of `mov [reg+0x6F8/6B8/6A8], rax` across full `.text` performed by raw-byte x86-64 modrm decode (no capstone needed).

No binary modified. REA binary closed at end of session.
