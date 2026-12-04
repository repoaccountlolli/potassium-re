---
date: 2026-11-29
scope: Plan §1 anchor table full refutation
status: SEALED by F21 + F31 + F153
---

# Plan §1 cb-install VAs — fully refuted

## The claim (Plan §1)

| Primitive | VA | Bytes | Meaning (claimed) |
|---|---|---|---|
| cb.preresume install | 0x1803423D0 | `48 89 87 F8 06 00 00` | mov [rdi+0x6F8], rax |
| cb.userthread install | 0x18034C2DF | `48 89 87 B8 06 00 00` | mov [rdi+0x6B8], rax |
| cb.interrupt = NULL | 0x18034C2E6 | `48 C7 87 A8 06 00 00 00 00 00 00` | mov qword [rdi+0x6A8], 0 |

## The refutation (F21 verdict, sealed by F31 + F153)

All three VAs are **libcurl SMTP/POP3/FTP state machine writes**, NOT Luau cb-install.

Handler @ `0x180343AE0` touches XOR-C4 decoded libcurl strings:
- `"Got unexpected smtp-server response: %d"`
- `"STARTTLS denied"`
- `"EHLO %s"` / `"HELO %s"`
- `"MAIL failed"` / `"RCPT failed"`
- `"SMTPUTF8"`

`+0x738` is a 12-case switch on **SMTP state enum**, not Luau `co.status`. FUN_180344710 adjacent = FTP state (`"ftp_state_use_port()"`, `"We got a 421 - timeout"`).

The byte sequence `48 89 87 F8 06 00 00` (mov [rdi+0x6F8], rax) collides between Luau cb struct and libcurl SASL state field — at identical struct offsets. False-positive match by the `.text` byte scan that originally seeded Plan §1.

## Exhaustion proof

F21: 8 total `mov [r64+0x6F8], r64` sites in `.text`:
- 3 confirmed libcurl (SMTP/POP3/FTP state writes)
- 5 rbp-base inside curl-handle paths
- **0 Luau**

Zero writes via r8-r15. Luau cb-install **not visible at rest** via any `[r+0x6F8]=fn` byte pattern in Potassium.dll.

## Phase C implication

- **Cannot byte-copy** Potassium's cb-install sequence — there is nothing to copy.
- Luau cb-install must happen at runtime, not statically; the `gS` address resolves dynamically.
- Our Phase C runtime rewrite must derive cb-install from first principles against host Luau 0.748 ABI (slots gS+0x6A8/0x6B8/0x6F8 per `runtime/runtime.cpp:94-116` static_assert), not from "match Potassium's bytes".

## Still-open

- Where IS Potassium's real cb-install in Potassium.dll? If it exists at all at rest, it's inside the obfuscated post-Enigma body, not in the `.text` byte scan region.
- F15 Luau bytecode constants walk needed to confirm Potassium's bundled Luau version before any Phase C commits (F63 said compiler-only, no VM — may need host VM's slot layout regardless).
