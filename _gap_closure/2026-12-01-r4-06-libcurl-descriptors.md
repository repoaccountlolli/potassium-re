# R4-06: consumer of the XOR-C4 libcurl protocol descriptors (Potassium.dll)

**Target**: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
**SHA256**: `E3A333838DAA64D2433324FA17CBB5A26F6583AD48C7B9087C88B1ED7AD22233` (prefix E3A33383 matches), 10,548,736 bytes, x64, ImageBase `0x180000000`.
**Tools**: pefile 2024.8.26, capstone 5.0.7, python. No REA.
**Scripts**: `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\r406\` (p1 to p7, rdis.py, p5.py builds `refs.pkl`).

## 0. Result in one screen

- The descriptors are **libcurl-shaped `Curl_handler` records**, 0xA0 bytes = 20 qwords each. Prior R3-12 windows (`0x180407888` etc.) are **+0x28 / +0x38 offsets inside records**, not record starts.
- There is **no `handlers[]` array and no linear iterator**. Lookup is a **67-bucket open hash table** at VA `0x1803FF990` .. `0x1803FFBA8` (`67 * 8 = 0x218`). Each bucket holds a pointer to one record, single probe, no chaining.
- **20 records** are present (SMTP, SMTPS, SMB, SMBS, FTP, FTPS, HTTP, HTTPS, IMAP, IMAPS, POP3, POP3S, RTSP, TELNET, TFTP, DICT, MQTT, FILE, GOPHER, GOPHERS).
- The "duplicated" tables are the **TLS twin** records (SMTPS next to SMTP, SMBS next to SMB). They share the same 0x08..0x60 handler pointers and differ only in scheme, port and protocol bit.
- Consumers found (all byte-cited below): C1 `0x1803145D0` (C-string name lookup), C2 `0x1803146A0` (length-given lookup, called by the comma-list protocol parser `0x1802FF09A`), C3 inlined copy inside the URL scheme resolver `0x180316D30` (called from `0x180315110`).
- **Important for the next step**: the consumers dereference bucket qwords **without** XOR. The bucket values are XOR-C4 encoded in the file. So a decode pass must run in memory before first use, and no such pass exists in this DLL's code that I could find. Consistent with gap01 (decoder in outer `Potassium.exe`), not re-verified here.

## 1. Corrections to prior notes

| Prior claim | Status now |
|---|---|
| R3-12 / gap03b: "0 RIP-relative refs to `0x180407xxx`" | **Not reproduced.** A full linear sweep (1,035,759 insns, 2,452 undecodable bytes resynced) finds `lea rbp,[rip+...]` at `0x180343B10` -> `0x180407900` (SMTPS record start). The earlier sweep stopped early. |
| R3-12 "XOR-C4 tables are duplicated, 0xA0 apart" | Correct stride, wrong meaning. Stride = record size. The pairs are SMTP/SMTPS and SMB/SMBS. |
| R3-12 T1 slot 13 port `25` at `0x180407888+0x68` | Port is at record `+0x90` (u32). Decoded value 25 at `0x1804078F0` = record `+0x90`. Correct value, the struct offset in the task brief (`defport @ 0x80`) is wrong. |
| R3-12 "slot 3/4 = smtp auth `AUTHENTICATE`" | `0x18033E9D0` has **no pdata entry**. Label not re-verified this session. Used only as an address here. |
| gap03b "XOR-C4 encoded table consumer outside DLL" | Partially wrong. The consumer **is inside the DLL** (C1/C2/C3). What is outside is the decode step (not located). |

## 2. Storage encoding

- Every qword in `.rdata` that holds a pointer, and every ASCII scheme string, is stored as `byte ^ 0xC4` (qword value `^ 0xC4C4C4C4C4C4C4C4`). Verified: `0x180407738` decodes to the bytes `73 6D 74 70` = `"smtp"` after XOR-C4.
- Raw file bytes for the bucket pointers (VA = raw in `.rdata`):

| bucket | VA | stored (enc) | decoded record |
|---|---|---|---|
| 6 | `0x1803FF9C0` | `c4c4c4c54484bca4` | `0x180407860` (smtp) |
| 8 | `0x1803FF9D0` | `c4c4c4c544845214` | `0x1804096D0` (smb) |
| 9 | `0x1803FF9D8` | `c4c4c4c54484bdc4` | `0x180407900` (smtps) |
| 36 | `0x1803FFAB0` | `c4c4c4c5448453b4` | `0x180409770` (smbs) |

Full bucket list in section 4.

## 3. The hash (byte-cited from `0x180314600..0x180314658`, `0x180332A90`)

Lookup key: scheme name, case-folded. Code:

```
180314605: mov edi, 0x3d2                 ; h = 0x3d2
180314615: movzx ecx, byte [r14]          ; c = name[i]
180314619: call 0x180332a90               ; eax = tolower_tbl[c]   (tbl VA 0x180403d80)
18031461e: shl edi, 5                     ; h <<= 5
180314625: movsx ecx, al
180314628: add edi, ecx                   ; h += lower(c)          (h = (h<<5) + lower(c))
18031462e: jne 0x180314615                ; loop len times
180314635: mov eax, 0x7a44c6b
18031463f: mul edi ; shr edx,1            ; edx = (h * 0x7A44C6B) >> 33  == h / 67
180314643: imul eax, edx, 0x43 ; sub edi, eax   ; idx = h % 67
18031464a: lea rdi, [rip+0xeb33f]         ; table VA 0x1803FF990
180314651: mov rdi, [rdi + rax*8]         ; bucket (encoded in file)
180314655: test rdi,rdi ; je miss
18031465a: mov rdx, [rdi]                 ; record->scheme (char*, decoded at runtime)
180314663: call 0x1803211d0               ; case-insensitive compare(name, scheme, len)
180314668: test eax,eax ; je miss
18031466c: mov rcx,[rdi] ; cmp byte [rbx+rcx],0 ; jne miss   ; scheme[len]==0
180314675: mov rax, rdi                   ; return record
```

- `0x180332A90` = `movzx eax, byte [rax + 0x180403D80]`. Byte table at `0x180403D80`, XOR-C4 decoded: `A..Z -> a..z` verified for 0x41..0x5A. Full 256-byte table not checked.
- Magic divide verified: `((h * 0x7A44C6B) >> 33) == h / 67` on 2,000,000 random 32-bit h, 0 mismatches.
- Hash of the 20 names mod 67 equals the bucket they sit in (table in section 4, all 20 match).

## 4. Bucket table at VA 0x1803FF990 (67 slots), decoded

Non-null buckets (20 of 67). Scheme read from `record[0]`, decoded.

| bucket | record | scheme | defport (u32 +0x90) | protocol (u32 +0x94) | family (u32 +0x98) | flags (u32 +0x9C) |
|---|---|---|---|---|---|---|
| 0 | 0x180409020 | file | 0 | 0x400 | 0x400 | 0x50 |
| 3 | 0x180406C60 | gophers | 70 | 0x20000000 | 0x2000000 | 0x1 |
| 6 | 0x180407860 | smtp | 25 | 0x10000 | 0x10000 | 0x444 |
| 8 | 0x1804096D0 | smb | 445 | 0x4000000 | 0x4000000 | 0x0 |
| 9 | 0x180407900 | smtps | 465 | 0x20000 | 0x10000 | 0x445 |
| 10 | 0x180405F20 | telnet | 23 | 0x40 | 0x40 | 0x40 |
| 11 | 0x180406BC0 | gopher | 70 | 0x2000000 | 0x2000000 | 0x0 |
| 12 | 0x180406680 | tftp | 69 | 0x800 | 0x800 | 0x4040 |
| 16 | 0x180407F10 | ftps | 990 | 0x8 | 0x4 | 0x1067 |
| 17 | 0x1804024D0 | http | 80 | 0x1 | 0x1 | 0x2080 |
| 18 | 0x180406D80 | imap | 143 | 0x1000 | 0x1000 | 0x404 |
| 26 | 0x180402570 | https | 443 | 0x2 | 0x1 | 0x2181 |
| 35 | 0x1804091A0 | rtsp | 554 | 0x40000 | 0x40000 | 0x0 |
| 36 | 0x180409770 | smbs | 445 | 0x8000000 | 0x4000000 | 0x1 |
| 41 | 0x1804074E0 | pop3 | 110 | 0x4000 | 0x4000 | 0x444 |
| 52 | 0x180405D70 | dict | 2628 | 0x200 | 0x200 | 0x40 |
| 56 | 0x1804098E0 | mqtt | 1883 | 0x10000000 | 0x10000000 | 0x0 |
| 57 | 0x180407580 | pop3s | 995 | 0x8000 | 0x4000 | 0x445 |
| 58 | 0x180406E20 | imaps | 993 | 0x2000 | 0x1000 | 0x405 |
| 66 | 0x180407E70 | ftp | 21 | 0x4 | 0x4 | 0x1866 |

Notes:
- `protocol` values are single bits (`0x1`=http, `0x2`=https, `0x4`=ftp, `0x8`=ftps, `0x10000`=smtp, `0x20000`=smtps, `0x4000000`=smb, `0x8000000`=smbs, ...). This is the libcurl `CURLPROTO_*` pattern. The header is **not in the binary**; the bit pattern is read, the name mapping is from libcurl knowledge.
- `family` and `flags` are read as data. Their meaning is not byte-verified.
- Port numbers match the protocol: 25/465 SMTP(S), 445 SMB(S), 21/990 FTP(S), 80/443 HTTP(S), 110/995 POP3(S), 143/993 IMAP(S), 554 RTSP, 1883 MQTT, 23 telnet, 69 tftp, 70 gopher(s), 2628 dict. These are plausible but the numeric checks are not byte-cited to a second source.

## 5. Descriptor layout (decoded; field names per libcurl 8.x order, offsets verified by data)

Record size **0xA0** = 20 qwords. Offsets below are record-relative.

### 5.1 SMTP record `0x180407860` (scheme `"smtp"` at `0x180407738`)

| off | value | target | prior label (R3-12, not re-read this session) |
|---|---|---|---|
| +0x00 | `0x180407738` | rdata `"smtp"` | scheme |
| +0x08 | `0x180342750` | fn 0x180342750..0x1803427A0 | setup_connection (`smtp_setup_connection`) |
| +0x10 | `0x1803420D0` | fn 0x1803420D0..0x180342115 | do_it (unlabeled, 0x45 bytes) |
| +0x18 | `0x1803422A0` | fn 0x1803422A0..0x180342377 | done (`smtp_done`) |
| +0x20 | 0 | - | do_more = NULL |
| +0x28 | `0x180342380` | fn 0x180342380..0x180342573 | connect_it (`smtp_connect`) |
| +0x30 | `0x180342670` | fn 0x180342670..0x1803426AA | connecting (0x3A bytes, 1 call) |
| +0x38 | `0x1803426B0` | fn 0x1803426B0..0x180342743 | doing (`smtp_doing`) |
| +0x40 | `0x18033E9D0` | no pdata | proto_getsock |
| +0x48 | `0x18033E9D0` | no pdata | doing_getsock (same as +0x40) |
| +0x50 | 0 | - | domore_getsock = NULL |
| +0x58 | 0 | - | perform_getsock = NULL |
| +0x60 | `0x180342580` | fn 0x180342580..0x1803425C1 | disconnect (QUIT sender) |
| +0x68 | 0 | - | readwrite = NULL |
| +0x70 | 0 | - | connection_check = NULL |
| +0x78 | 0 | - | (attach?) = 0 |
| +0x80 | 0 | - | (unknown) = 0 |
| +0x88 | 0 | - | (unknown) = 0 |
| +0x90 | u32 `0x19` (25) | - | defport |
| +0x94 | u32 `0x10000` | - | protocol |
| +0x98 | u32 `0x10000` | - | family |
| +0x9C | u32 `0x444` | - | flags |

### 5.2 SMTPS record `0x180407900` (scheme `"smtps"` at `0x180407740`)

Identical to SMTP at +0x08..+0x88 (same 13 pointer slots). Differences:
- +0x00: `0x180407740` (`"smtps"`).
- +0x90: u32 `0x1D1` (465).
- +0x94: u32 `0x20000`.
- +0x98: u32 `0x10000` (same as SMTP).
- +0x9C: u32 `0x445`.

### 5.3 SMB record `0x1804096D0` (scheme `"smb"` at `0x180409810`)

| off | value | target | prior label |
|---|---|---|---|
| +0x00 | `0x180409810` | rdata `"smb"` | scheme |
| +0x08 | `0x18034B6F0` | fn 0x18034B6F0..0x18034B82B | setup_connection (URL-path parse, R3-12) |
| +0x10 | `0x18034BB30` | no pdata | do_it |
| +0x18 | 0 | - | done = NULL |
| +0x20 | 0 | - | do_more = NULL |
| +0x28 | `0x18034B830` | fn 0x18034B830..0x18034B854 | connect_it |
| +0x30 | `0x18034B960` | fn 0x18034B960..0x18034BB24 | connecting (0x1C4 bytes, 6 calls, R3-12) |
| +0x38 | `0x18034BB50` | fn 0x18034BB50..0x18034BBC2 | doing (SMB request-state, R3-12) |
| +0x40 | `0x18034C590` | no pdata | proto_getsock |
| +0x48 | `0x18034C590` | no pdata | doing_getsock |
| +0x60 | `0x18034C520` | fn 0x18034C520..0x18034C58C | disconnect |
| +0x90 | u32 `0x1BD` (445) | - | defport |
| +0x94 | u32 `0x4000000` | - | protocol |
| +0x98 | u32 `0x4000000` | - | family |
| +0x9C | u32 `0x0` | - | flags |

Zero in all other slots (+0x18, +0x20, +0x50, +0x58, +0x68..+0x88).

### 5.4 SMBS record `0x180409770` (scheme `"smbs"` at `0x180409814`)

Identical to SMB at +0x08..+0x88. Differences: +0x00 scheme `"smbs"`, +0x94 = `0x8000000`, +0x9C = `0x1`.

### 5.5 The four R3-12 windows, as offsets into records

| R3-12 window | = record + | record | Slot 0 of window |
|---|---|---|---|
| `0x180407888` (T1) | +0x28 | SMTP | connect_it |
| `0x180407928` (T2) | +0x28 | SMTPS | connect_it |
| `0x180409708` (T3) | +0x38 | SMB | doing |
| `0x1804097A8` (T4) | +0x38 | SMBS | doing |

So the 0xA0 "duplicates" are these windows at the same offset in the two records of each pair.

## 6. Why the records look duplicated

The TLS variant of a protocol reuses the plain protocol handler functions. Byte evidence:
- SMTP vs SMTPS: all pointer slots +0x08..+0x60 are identical. Differences are only scheme, defport (25 vs 465), protocol bit (`0x10000` vs `0x20000`) and flags (`0x444` vs `0x445`).
- SMB vs SMBS: all pointer slots identical. Differences are only scheme, protocol bit (`0x4000000` vs `0x8000000`) and flags (`0x0` vs `0x1`). Both use port 445.
So the 0xA0 pattern is a **record stride** shared by 20 records, not a copy-paste in the binary. It matches the libcurl pattern where `Curl_handler_smtps` points at the same `smtp_*` functions as `Curl_handler_smtp`.

## 7. Consumer C1: name lookup `0x1803145D0`

Entry: `rcx = const char* name`. The first ~0x2A bytes compute `len = strlen(name)`, then:

```
1803145dd: mov rbx, -1 ; inc rbx ; cmp byte [rcx+rbx],0 ; jne   ; rbx = strlen
1803145ed: lea rax,[rbx-1]
1803145f6: cmp rax, 6 ; ja 0x180314688                          ; len in 1..7 only, else NULL
180314600: ...hash body (section 3)...
```

Fall-through into the hash body at `0x180314600`. Fail path `0x180314688` returns 0.

Direct callers (`call 0x1803145D0`, byte-verified in the sweep):

| call site | containing fn (pdata) |
|---|---|
| 0x18032975B | 0x180329440..0x180329971 |
| 0x18034DEC0 | 0x18034DEA1..0x18034E5AC |
| 0x18034DF03 | 0x18034DEA1..0x18034E5AC |
| 0x18034E239 | 0x18034DEA1..0x18034E5AC |
| 0x18034E74D | 0x18034E60A..0x18034ECD0 |
| 0x18034F4EE | 0x18034F490..0x18034F816 |
| 0x18034FC68 | not resolved |

The `0x18034DEA1` caller reads the name from `[rdi]` (a struct field) right before the call (`mov rcx,[rdi]; test rcx,rcx; je ...; call 0x1803145D0`). No direct caller found for the enclosing functions themselves; they are reached indirectly (not traced).

## 8. Consumer C2: length-given lookup `0x1803146A0`, and the protocol-list parser `0x1802FF09A`

`0x1803146A0(rcx=name, rdx=len)`: gate `len-1 <= 6`, then the same hash body (`0x1803146C4`), same bucket read `lea rbx,[0x1803FF990]` at `0x180314714`, same compare `0x1803211D0`.

Single direct caller: `0x1802FF0D8`, inside **`0x1802FF09A..0x1802FF10E`**:

```
1802ff0a0: mov edx, 0x2c           ; ','
1802ff0ab: call 0x1803d768e         ; strchr-like split (identity not byte-verified)
1802ff0ba..: ; token = [rdi .. ',' ) ; len = rdx
1802ff0d8: call 0x1803146a0         ; rax = record for token
1802ff0e2: mov eax, dword [rax+0x94]
1802ff0e8: or  dword [rsi], eax      ; out_mask |= record.protocol
```

Reading: this is a comma-separated protocol-name list parser that ORs each named protocol's `protocol` bit (+0x94) into a caller-owned mask. That is the shape of libcurl `CURLOPT_PROTOCOLS` / `REDIR_PROTOCOLS` parsing. The function has no direct callers; it is reached through a pointer or table (not traced).

## 9. Consumer C3: URL scheme resolver inside `0x180316D30`

- `0x180316D30..0x1803174FC` contains an **inlined copy** of the same hash: `0x18031712D` (seed `0x3d2`), loop `0x180317132..0x18031714B` (call `0x180332A90`, `shl 5`, add), `mul`/`shr`/`imul 0x43` at `0x18031714D..0x180317159`, bucket read `lea rbx,[0x1803FF990]` at `0x18031715D`, `mov rbx,[rbx+rax*8]` at `0x180317164`, compare call `0x18031717A`.
- Same function holds the error string **`"URL rejected: %s"`** at `0x180316E5C`.
- Direct caller: `0x180315110` (call at `0x180315110`, fn `0x1803150A0..0x180315A6E`). The caller tests the return value at `0x180315115`.

So C3 is the URL-path resolver (scheme -> handler). It is the main consumer of `Curl_handler` for URL parsing. Exact scheme-length extraction before `0x18031712D` is not traced in this pass.

## 10. Direct code references to records (not via the table)

| site | target | function | note |
|---|---|---|---|
| 0x180343B10 | 0x180407900 (SMTPS record) | 0x180343AE0..0x1803440B8 (R3-12 label: `smtp_statemach_act`) | `lea rbp` straight to the record. Purpose not traced. |
| 0x18034FD34 | 0x180407738 (`"smtp"`) | 0x18034F820..0x18035001A | after `0x1803211D0` compare, sets `rcx = "smtp"`. Hard-coded scheme branch. |

Refs to the bucket table itself (`0x1803FF990`): `0x18031464A` (C1 hash body), `0x180314714` (C2 hash body), `0x18031715D` (C3 inline). No other refs found.

## 11. Gaps and what is not verified

1. **No `handlers[]` array and no linear iterator.** The consumer is a hash lookup. A "count" of descriptors = 20 populated buckets out of 67. There is no NULL-terminated list to iterate.
2. **Decode of the bucket table in memory**: not located in this DLL. Consumers read bucket qwords raw. Next step: find the code that XOR-C4 decodes `0x1803FF990..0x1803FFBA8` and the records (candidate: outer `Potassium.exe`, per gap01; or an in-DLL init routine that writes a decoded copy).
3. **Function labels**: R3-12 labels (`smtp_connect`, `smtp_doing`, `smtp_done`, `smb request-state`) were used as hints only. Re-verifying them needs string xrefs per function (not done here). `0x18033E9D0`, `0x18034BB30`, `0x18034C590`, `0x18034BB30` have no pdata entry.
4. **Record fields +0x78..+0x88**: zero in the four inspected records. Their names (attach, etc.) are not verified.
5. **libcurl `CURLPROTO_*` names** for the bit values: from libcurl knowledge, not from this binary.
6. **Linear sweep**: 2,452 undecodable bytes in `.text` were skipped one at a time. Ref counts can miss refs inside data-in-code.
7. `0x1803D768E` identity (strchr-like) and the full 256-byte tolower table at `0x180403D80`: only A..Z checked.

## 12. Byte-cite index

- PE: ImageBase `0x180000000`; `.text` `0x180001000`, `.rdata` `0x1803EB000`, `.data` `0x1804DE000`, `.pdata` `0x1804FA000`.
- Bucket table: VA `0x1803FF990`, 67 * 8 bytes, XOR-C4 encoded in file (file offset of VA `0x1803FF9C0` = `0x3FEBC0`).
- Tolower: VA `0x180403D80`, function `0x180332A90`.
- Compare: function `0x1803211D0`, case-insensitive with length, `r8` = len.
- Hash body: `0x180314600`..`0x180314658` (C1), `0x1803146C4`..`0x180314712` (C2), `0x18031712D`..`0x18031715D` (C3).
- Record size: 0xA0. SMTP `0x180407860`, SMTPS `0x180407900`, SMB `0x1804096D0`, SMBS `0x180409770`.
- Scheme strings: `0x180407738` "smtp", `0x180407740` "smtps", `0x180409810` "smb", `0x180409814` "smbs" (all XOR-C4).

## 13. Next steps (not done here)

1. Find the decode routine for `0x1803FF990..0x1803FFBA8` and records: search outer `Potassium.exe` for `0xC4` loops over `.rdata`-sized ranges, or the XOR-C4 decode stub noted in gap01.
2. Re-verify the R3-12 function labels with string xrefs (`smtp_connect` string list, `SMB upload needs to know the size up front`).
3. Trace the callers of `0x1802FF09A` (protocol-list parser) and `0x180315110` (URL resolver) up to the Luau-facing API, if it exists.
