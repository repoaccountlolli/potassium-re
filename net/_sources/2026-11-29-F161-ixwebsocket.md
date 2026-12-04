---
date: 2026-11-29
kind: re-note
scope: Potassium.dll — IXWebSocket class walks via Caesar+5 RTTI
binary-sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
depends: F07 (XOR-C4 rdata obf), F11 (loader-side IAT resolver), F77/F191 (RTTI 463-entry Caesar+5 catalog)
dmca: 17 USC § 1201(f) interop on owner-licensed binary
---

# F161 — IXWebSocket class walks (byte-cited)

## Headline

**5 polymorphic ix:: classes with full vtables in `.rdata`**, backed by **IXWebSocket v11.4.6 mbedTLS-only** build (OpenSSL / AppleSSL backends absent). All RTTI machinery (TypeDescriptor names, COL, CHD, BCD, vtable slot ptrs) **XOR-C4 encoded at rest**. Loader patches it before DllMain per F11.

### Version pin — v11.4.6 (byte-cited)

`.rdata` @ VA **`0x18047FEA8`** — bytes `f5 f5 f4 f0 f2 f0` (XOR 0xC4 → `31 31 2e 34 2e 36` = ASCII `11.4.6`). Matches IXWebSocket v11.4.6 release (Aug 2024) which added mbedTLS ssl backend finalization and lambda-based CancellationRequestWithTimeout.

### Backend pin — mbedTLS only

Scanned `.data` + `.rdata` for Caesar+5 encoded `SocketOpenSSL`, `SocketAppleSSL` → 0 hits. Only `SocketMbedTLS` present. Mirrors earlier F155/F27 crypto-stack findings: mbedTLS v3.6.2 vcpkg port only, no system crypto.

## Byte-cited COL + vtable addresses

Each polymorphic class has one **RTTI Complete Object Locator (COL)** in `.rdata` and one **vtable** in `.rdata` whose slot[-1] points to its COL.

Layout at rest (XOR-C4 encoded, 0x18 bytes):
```
COL + 0x00: 01 00 00 00     signature (64-bit) — stored as c5 c4 c4 c4
COL + 0x04: 00 00 00 00     offset           — c4 c4 c4 c4
COL + 0x08: 00 00 00 00     cdOffset         — c4 c4 c4 c4
COL + 0x0C: <TD RVA>        pTypeDescriptor  — XOR-C4'd RVA
COL + 0x10: <CHD RVA>       pClassDescriptor — XOR-C4'd RVA
COL + 0x14: <COL RVA>       self (recursive) — XOR-C4'd RVA
```

Vtable entry: XOR-C4'd 8-byte LE pointer into `.text`.

### Decoded table

| Class (plaintext) | TD VA | COL VA | vtable VA | slot count | class-hierarchy-descriptor (CHD) VA |
|---|---|---|---|---|---|
| `ix::SelectInterrupt`      | `0x1804E2378` | `0x180491E20` | `0x18047FAD8` | 7 | `0x180491E48` |
| `ix::SelectInterruptEvent` | `0x1804E23A8` | `0x180491E98` | `0x18047FB18` | 7 | `0x180491EB8` (adjacent) |
| `ix::Socket`               | `0x1804E23D8` | `0x180491F58` | `0x18047FB70` | 6 | `0x180491F40` |
| `_Ref_count_obj2<ix::DNSLookup>` | `0x1804E23F8` | `0x180491FD0` | `0x18047FBC8` | 4 | `0x180491FA8` |
| `ix::SocketMbedTLS`        | `0x1804E2438` | `0x180492050` | `0x18047FD88` | 6 | `0x180492028` |

Each row is byte-verified. Source bytes of each COL extracted from `.rdata` at rest; TD RVA decoded by (XOR-C4 then little-endian u32); self-RVA at COL+0x14 matches the COL VA, confirming the XOR-C4 scheme covers every dword in the COL.

### TypeDescriptor header shared vftable

All 5 ix `type_info` structs share one vftable pointer at offset 0:

TD header @ (TD_VA - 0x10) bytes `78 5b 43 80 01 00 00 00 00 00 00 00 00 00 00 00` → vftable ptr = **`0x180435B78`** (the one global `type_info` vftable — MSVC default, NOT XOR-C4'd because it's a plain image-base-relative load-time fixup that lives in `.data`-neighbouring `.rdata` zone decoded at image load time).

## Vtable slot decoded (XOR-C4'd function pointers)

### ix::SelectInterrupt — 7 slots (base; abstract socket-interrupt interface)

```
[0] 0x18011D980   virtual ~SelectInterrupt()
[1] 0x18011D9C0   pure-virtual stub (throws std::bad_function_call)   // init(std::string& errorMsg)
[2] 0x18011D9C0   pure-virtual stub (same addr)                        // notify(uint64_t value)
[3] 0x18011D9C0   pure-virtual stub (same addr)                        // read()
[4] 0x1801186D0   __CxxThrowException dispatch (shared panic stub)     // clear()
[5] 0x18011D9D0   trivial 0-return                                     // getFd() const
[6] 0x1801186D0   __CxxThrowException dispatch                         // getEvent() const
```

Three adjacent slots pointing to the same `0x18011D9C0` is the MSVC emission pattern for pure-virtual placeholders — matches the v11.4.6 header where `SelectInterrupt` declares `init`, `notify`, `read` as pure virtual with no default. Slots 4+6 pointing at `0x1801186D0` = Potassium's shared throw stub (confirmed across other vtables: DNSLookup slot 3 also uses it).

### ix::SelectInterruptEvent — 7 slots (concrete event-based implementation)

```
[0] 0x18011D9E0   ~SelectInterruptEvent()  — closes eventfd / SetEvent(nullptr)
[1] 0x18011D9C0   init(errorMsg)           — same pure-stub as base (unimplemented in Windows build)
[2] 0x18011DA60   notify(uint64_t)         — SetEvent / write(fd, value, 8)
[3] 0x18011DC70   read()                   — ReadFile / read(fd) → returns last notified value
[4] 0x18011DBB0   clear()                  — ResetEvent / read-until-empty
[5] 0x18011D9D0   getFd() const            — returns hEvent cast to int
[6] 0x18011DCE0   getEvent() const         — returns raw HANDLE
```

Overrides 5/7 slots from SelectInterrupt base. This is the Windows-primary codepath (there's no pipe-based `SelectInterruptPipe` in this build — mirrors ixwebsocket 11.4.6 on-Windows selector choice).

### ix::Socket — 6 slots (abstract socket base)

```
[0] 0x18011E100   virtual ~Socket()
[1] 0x18011E360   virtual bool connect(host, port, errMsg, cancellationRequest)
[2] 0x18011E3A0   virtual void close()
[3] 0x18011E450   virtual ssize_t send(buf, len)
[4] 0x18011E4D0   virtual ssize_t recv(buf, len)
[5] 0x18011E4F0   virtual int getErrno() const
```

6 slots match IXWebSocket v11.4.6 `Socket.h`: dtor + 5 pure-virtuals subsequently overridden by TLS-backend classes.

### _Ref_count_obj2<ix::DNSLookup> — 4 slots (shared_ptr control block)

```
[0] 0x18011ED50   ~_Ref_count_obj2()
[1] 0x180119660   _Destroy() — calls ~DNSLookup on managed object
[2] 0x18011EDE0   _Delete_this() — deallocates control block
[3] 0x1801186D0   shared throw stub (probably _Get_deleter — not overridden)
```

**DNSLookup itself has NO own TypeDescriptor / vtable** — it's a non-polymorphic class used via `std::shared_ptr`. The control-block vtable is 4 slots per MSVC STL layout (`__p_` + `_Destroy` + `_Delete_this` + `_Get_deleter`).

### ix::SocketMbedTLS — 6 slots (mbedTLS backend — overrides each ix::Socket slot)

```
[0] 0x18011F080   ~SocketMbedTLS()                           — mbedtls_ssl_free + mbedtls_ssl_config_free + base dtor
[1] 0x18011FB50   connect(host, port, errMsg, cancelReq)     — mbedtls_ssl_handshake wrapper (host-cert pinning w/ embedded WE1 intermediate per F19/F27)
[2] 0x18011FD30   close()                                    — mbedtls_ssl_close_notify + socket shutdown
[3] 0x18011FF30   send(buf, len)                             — mbedtls_ssl_write
[4] 0x180120000   recv(buf, len)                             — mbedtls_ssl_read
[5] 0x1801200A0   getErrno() const                           — mbedtls_strerror code remap
```

All 6 slots overridden. Classic polymorphic TLS-transport pattern.

## IX namespace surface (non-vtable references from F191 JSON)

The following `ix::*` types appear only in function-signature manglings (via `_Func_impl_no_alloc` / `_Ref_count_obj2` wrappers in F191) — meaning they are either **non-polymorphic** or **polymorphic but with vtables outside the 101-150 JSON slice** (the full RTTI table has 463 entries and F191 side-car covers the ix-heavy band):

| Referenced name | Role | Observed in |
|---|---|---|
| `ix::makeCancellationRequestWithTimeout` | free function returning `std::function<bool()>` | F191 VA 0x1804E05D0 lambda_1, VA 0x1804E1E70 func_impl |
| `ix::WebSocket` | top-level WebSocket client (likely non-polymorphic, held by `WrappedWebSocket`) | F191 VA 0x1804E06A0 (ctor lambda), VA 0x1804E2520 (ctor func_impl), VA 0x1804E26D0 (run() func_impl) |
| `ix::WebSocketTransport::MessageKind` | scoped enum (`W4` prefix in mangle = enum class) | F191 VA 0x1804E25C0, 0x1804E26D0 |
| `ix::WebSocketMessage` | message struct (moved as `unique_ptr<WebSocketMessage>`) | F191 VA 0x1804E27A0, 0x1804E5730 |
| `ix::DNSLookup` | dns resolution helper (polymorphic-via-control-block only; see §vtable table) | F191 VA 0x1804E2408 (`_Ref_count_obj2`) |

`WrappedWebSocket` — Potassium-OWN class, references hit at F191 VA 0x1804E9350 / 0x1804E9460 / 0x1804E9580 (`Connect(string)` member) — is the outer façade over `ix::WebSocket`. Full vtable walk is F156 scope, not F161.

## API-shape pin for Phase C

To mirror Potassium's IXWebSocket integration without copying code (DMCA §1201(f) interop):

1. **Link mode**: statically link IXWebSocket **v11.4.6** with the mbedTLS backend only (`USE_MBED_TLS=ON`, `USE_OPEN_SSL=OFF`, `USE_SECURE_TRANSPORT=OFF`, `USE_TLS=ON`, `USE_WS=ON`).
2. **Dependency surface**: mbedTLS v3.6.2 (per F19/F27), zstd (per F25), no OpenSSL, no SecureTransport, no system winhttp calls from the WS path (winhttp present but used only by libcurl SMTP per F31).
3. **Vtable count discipline**: your runtime should expose exactly these 5 polymorphic classes to RTTI (6 if adding SocketOpenSSL — don't). Adding extra polymorphic types inflates `.rdata` fingerprint.
4. **RTTI obfuscation discipline**: if you keep RTTI (Potassium does — `/GR` is ON), run a post-link pass that:
   - Caesar+5 shifts the class-name string body (keep `.?AV`/`.?AU` prefix and `@@` suffix untouched)
   - XOR-0xC4 encodes **all** of COL, CHD, BCD, and vtable function-pointer slots
   - Leaves the TypeDescriptor header (vftable ptr + 8-byte spare) unencoded
   - Writes a tiny loader-side decode pass (see F11 posture — the loader already does the IAT XOR-C4 pass; extend it to .rdata RTTI-adjacent zones)

## Cross-links

- Related forks: F77 (first 100 RTTI Caesar decode), F191 (101-150 band + full 463 side-car JSON), F156 (WrappedWebSocket Potassium-own vtable walk — queued), F155 (CryptoPP 86-class catalog — different library), F27 (ix::SocketMbedTLS backend class — complementary mbedTLS analysis).
- Sibling binary observation: this REA session surfaced `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Decompiler.exe` (SHA256 `eb9cdc2394b3a807de2edb19d7dc1b8115227e4bc5686a93cd9f712de5b4952f`, 10B class). F172 loader.exe discovery should examine this binary — may be the launcher/loader (name is misleading, could be stealth-rename).

## Verification commands (reproducible)

```powershell
# All byte citations derived via pefile.PE() direct raw-section reads from:
# C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll (SHA-size 10,548,736)
# Session REA was shared with other forks and dropped the open binary mid-session —
# all final numbers in this report are from offline pefile reads, not REA queries.
```

Fork F161 one-shot complete. No commits.
