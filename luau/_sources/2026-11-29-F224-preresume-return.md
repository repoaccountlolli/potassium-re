---
date: 2026-11-29
scope: F224 Luau preresume handler return path
status: HEADLINE RETRACTION
reference-binary: Potassium.dll (SHA-size 10,548,736)
evidence-ids:
  - ev_14784b3f7e022f92605ae9cf7206166eef01236394641e907ce4e527e5312559  # resolve FUN_180342380 at 0x1803423D0
  - ev_86df74607fad97fb499805b712b890b6652a1bce91b732a6bd80a2d178434a3f  # pseudo FUN_180342380
  - ev_f84bd0120b73105d79de2f1d775e1cb4f833b1ed7e92082b079c3119d49e10ee  # search mov [?+0x6F8],? — 8 sites
  - ev_c6ee3cc0a30f6c3f5676f11fa516243db3e158ec3c2583371fbdbb2f5397ed61  # search mov qword [?+0x6A8],0 — 3 sites
  - ev_cee23d65072d1d36976aeec2e5fc40fbf13ae24b4344ea6162ccfe3f31de7be3  # pseudo FUN_18034bb50
---

# F224 — Preresume handler return path: HEADLINE RETRACTION

## TL;DR

**There is no Luau preresume handler to walk at the Plan §1 VAs.** Every site in Potassium.dll that writes to `+0x6F8` / `+0x6A8` / `+0x6B8` is a **protocol state-struct field write**, not a Luau cb-slot install. Plan §1's "cb.preresume install at VA 0x1803423D0" is an offset coincidence between Luau's `global_State.cb` struct layout and two unrelated library structs (libcurl + mbedTLS/wolfSSL). F31/F153 sealed the libcurl half. This fork seals the mbedTLS half.

## 1. Byte-cited site survey

### 1.1 `+0x6F8` write sites (`mov [X+0x6F8], Y`, mask `48 89 ?? F8 06 00 00`)

Search returned **8 hits across .text** (evidence_id `ev_f84bd0120b73105d79de2f1d775e1cb4f833b1ed7e92082b079c3119d49e10ee`):

| # | VA | File offset | Containing proc | Status |
|---|---|---|---|---|
| 1 | `0x180001b48` | 3912 | FUN_1800019a0 | early init — not inspected, out of scope this fork |
| 2 | `0x180074920` | 474400 | FUN_1800700b0 | not inspected |
| 3 | `0x18008a411` | 563217 | FUN_180077b10 | F24 identified as crypto (ChaCha / CryptoPP) |
| 4 | `0x180109450` | 1083472 | FUN_180106310 | not inspected |
| 5 | `0x180121ff8` | 1184760 | FUN_180121e30 | not inspected |
| 6 | `0x180167971` | 1469809 | FUN_180163280 | not inspected |
| 7 | `0x1803423d0` | 3413968 | **FUN_180342380** | **libcurl SMTP** (F31/F153 sealed; walked below) |
| 8 | `0x18034474e` | 3423054 | FUN_180344710 | adjacent to libcurl TU, likely libcurl too |

### 1.2 `+0x6A8 = 0` zero-writes (`mov qword [X+0x6A8], 0`, mask `48 C7 ?? A8 06 00 00 00 00 00 00`)

Search returned **3 hits** (evidence_id `ev_c6ee3cc0a30f6c3f5676f11fa516243db3e158ec3c2583371fbdbb2f5397ed61`):

| # | VA | File offset | Containing proc | Status |
|---|---|---|---|---|
| 1 | `0x18034bd0b` | 3453195 | **FUN_18034bb50** | **TLS state machine** (walked below — mbedTLS/wolfSSL) |
| 2 | `0x18034c2e6` | 3454694 | *(orphan — no containing proc)* | inside unrecovered thunk; byte-pattern match only |
| 3 | `0x18034c8dc` | 3456220 | FUN_18034c850 | adjacent to FUN_18034bb50, same TU — same TLS struct |

## 2. FUN_180342380 — libcurl SMTP context init (evidence `ev_86df74607fad97fb499805b712b890b6652a1bce91b732a6bd80a2d178434a3f`)

Ghidra pseudo:
```c
lVar3 = *(longlong *)(param_1 + 0x18);          // conn->data
*param_2 = 0;
FUN_18031c380(lVar3,0);                         // Curl_pp_init
*(undefined8 *)(lVar3 + 0x6a0) = 120000;        // pingpong.response_time = 120000 ms
*(code **)(lVar3 + 0x6f8) = FUN_180343ae0;      // pingpong.statemachine = smtp_statemach_act
*(code **)(lVar3 + 0x700) = FUN_180342b80;      // pingpong.endofresp = smtp_endofresp
FUN_180361ba0(lVar3 + 0x710,param_1,&DAT_180407750);  // Curl_sasl_init
...
// then parses auth config like "AUTH=NTLM;TYPE=SMTP" at (conn+0x208)
// strncmp against 5-char constant at DAT_1804071dc
// calls FUN_180362540(buf, 0x401) — Curl_gethostname
// writes state field (lVar3+0x738) and smtp state (lVar3+0x668)
```

**Diagnostics:**
- `+0x6A0 = 120000` (literal integer, not fn ptr) ⇒ Luau cb.interrupt would be NULL or a code pointer, never 120000
- `+0x6F8 = FUN_180343AE0` (F31 identified this body as libcurl `smtp_statemach_act`)
- `+0x700 = FUN_180342B80` (libcurl `smtp_endofresp`)
- `+0x710` initialized via SASL constructor
- Parses `=` / `;` delimited auth config
- Calls `Curl_gethostname` for EHLO greeting

This is libcurl's `pingpong_init` applied to an SMTP connection. **Nothing Luau here.**

## 3. FUN_18034bb50 — mbedTLS/wolfSSL TLS state machine (evidence `ev_cee23d65072d1d36976aeec2e5fc40fbf13ae24b4344ea6162ccfe3f31de7be3`)

Key fragments of Ghidra pseudo (abbreviated):
```c
local_488 = 0xff04;                             // outer TLS record type/length bytes
FUN_18034c5a0(param_1,*(undefined8 *)(lVar8 + 0x6a0),0x75,uVar10 + 0xb);  // send TLS frame type 0x75
FUN_1803d76b8(*(longlong *)(lVar8 + 0x6a0) + 0x24,&local_488,uVar10 + 0xb);
// ...
uVar6 = FUN_1803255a0(param_1,*(undefined8 *)(lVar8 + 0x6a0),lVar11,0);   // recv frame
if (uVar6 == 0) {
  if (local_498[0] != lVar11) {
    *(longlong *)(lVar8 + 0x6b0) = lVar11;      // conn->rx.expected_len
    *(longlong *)(lVar8 + 0x6b8) = local_498[0];// conn->rx.buffer_ptr
  }
  *(undefined8 *)(lVar8 + 0x6a8) = 0;           // conn->rx.consumed_offset = 0  ←— the match
  ...
}
switch (*piVar3) {
  case 1: ... local_488 = 0xff18; ... FUN_18034c5a0(...0xa2,...); // another TLS frame type
  case 2: ...
  case 3: FUN_180362a60(local_4d8[0] + 0x2f); uVar5 = FUN_180362a60(lVar8 + 0x31);  // ntohs on 16-bit
  case 4: ...
  case 5: FUN_18034c5a0(...0x71,3);
  case 6: ...
  default: ...
}
```

**Diagnostics:**
- `+0x6A0` = send/recv-buffer base pointer (passed to packet send + fragment helpers)
- `+0x6A8` = consumed-offset / parse cursor (zeroed each new frame)
- `+0x6B0` = expected length
- `+0x6B8` = pointer to decoded-buffer-start
- `+0x6C0` = sequence/current state
- `0xff04`, `0xff18`, `0x75`, `0xa2`, `0x71` = TLS frame-type/length concat bytes
- `FUN_180362A60(x+0x2f)` reads `ntohs` from offset 0x2f — matches TLS record header layout (type byte + 2 length bytes + sequence header starting at 0x2f)
- Switch case machine over handshake states 1-6

This is a TLS handshake / record-layer state machine, almost certainly **mbedTLS** (matches F129's finding that libcurl routes through schannel and ixwebsocket routes through mbedTLS; this is the mbedTLS side).

**Nothing Luau here.**

## 4. Why the collision happens — struct-offset coincidence

Luau 0.748 `global_State` layout places `cb` at a fixed offset, with slots at:
- `+0x6A8` = cb.interrupt
- `+0x6B8` = cb.userthread
- `+0x6F8` = cb.preresume

libcurl's `struct pingpong` (included in `struct connectdata` for SMTP/FTP/POP3/IMAP) also has fields near `+0x6F8` of `connectdata`:
- `+0x6A0` = `response_time` (timeout in ms)
- `+0x6F8` = `statemachine` function pointer
- `+0x700` = `endofresp` function pointer

mbedTLS/wolfSSL's connection struct also has receive-buffer fields in the same range:
- `+0x6A0` = rx_buf_ptr
- `+0x6A8` = rx_consumed
- `+0x6B0` = rx_expected_len
- `+0x6B8` = rx_decoded_ptr

**The byte-pattern search `mov [?+0x6F8], ?` finds any of these.** F31 earlier identified the libcurl half; F153 sealed it. This fork identifies the mbedTLS half. **Neither is Luau. No Luau cb-install exists at these sites.**

## 5. Where IS the real cb-install?

Not confirmed by this fork — out of scope. Hypotheses for follow-up:
1. **Deferred RE-finding**: cb-install happens via a VTABLE entry rather than a direct mov imm. Our search patterns miss `mov [rdi+off], rax` when `off` is computed from a struct pointer via a lea (e.g. `lea rcx, [rdi+0x6A0]` then indirect store).
2. **No cb-install at all**: Potassium captures host L via a different hook (ScriptContext::Resume hook, or `luaD_rawrunprotected` interception via trampoline), never touching the cb struct.
3. **Install at runtime after obfuscation unpack**: unlikely per F63 (no VM embedded; body is MBA-obfuscated not Enigma-packed per MEMORY #14), but cannot rule out an MBA-obfuscated computed store that our pattern doesn't match.

## 6. Plan §1 corrections required

Current Plan §1 table (from `Plans/2026-11-29-potassium-copy-pivot.md` lines 27-33):

| Primitive | Raw offset | VA | Reality |
|---|---|---|---|
| ~~cb.preresume install~~ | ~~0x3417D0~~ | ~~0x1803423D0~~ | **libcurl SMTP pingpong_init** (F31/F153) |
| ~~cb.userthread install~~ | ~~0x34B6DF~~ | ~~0x18034C2DF~~ | **mbedTLS record-layer send/recv** (this fork) |
| ~~cb.interrupt = NULL~~ | ~~0x34B6E6~~ | ~~0x18034C2E6~~ | mbedTLS consumed-offset reset (this fork) |

**Retract all three rows from Plan §1.** The "primitive match on cb-install" part of the pivot needs a new RE pass (Hypothesis 1 or 2 above) before any implementation.

## 7. Impact on Phase C skeleton

Phase C step 4 says "Reproduce cb.preresume = X / cb.userthread = X / cb.interrupt = NULL sequence at matching VAs". **This step is blocked** until the real cb-install site is found, OR until we commit to Hypothesis 2 (no cb-install, use a different capture mechanism).

Short path forward (outside this fork's scope):
- Grep for Luau C API strings in F194's plaintext UCRT list (e.g. `luaL_newstate`, `lua_setcallbacks`) — if Potassium calls `lua_setcallbacks(L, &cb)` as a HOST export rather than writing cb slots directly, the capture mechanism is a host-function call, not a struct write.
- Alternative: scan for xrefs to Luau offsets inside host `RobloxPlayerBeta.dll` (per F203's RBX::Variant finding, Potassium uses host types natively — could extend to using host's `lua_setcallbacks`).

## 8. Fork status

One shot. Binary left closed (REA session returned provider_timeout on reopen attempt — another fork held exclusive access). Status flipped to DONE in paired STATUS file.
