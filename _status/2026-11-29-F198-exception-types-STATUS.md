---
fork: F198
status: done
completed: 2026-11-29
---

34 unique catch-target TypeDescriptors identified. Byte-cited via F191 side-car JSON (lines + VAs) + unknown-bucket Caesar+5 decode (STL exception bases + nlohmann base/parse_error that F191's classifier missed).

Classification:
- CryptoPP: 14 (PK-verify heavy — BERDecodeErr, InvalidCiphertext, HashVerificationFailed, SelfTestFailure dominate)
- Luau: 4 (CompileError + Ast{Type,Stat,Expr}Error)
- nlohmann JSON v3.12.0: 4 (exception, parse_error, out_of_range, invalid_iterator)
- STL bases: 11 (exception, bad_alloc, bad_cast, bad_array_new_length, runtime_error, system_error, filesystem_error, error_category + 3 internals)
- winreg: 1 (RegException)
- Potassium-own lambda-captured: 2 (rconsoleinput UNC lambda, request UNC lambda)
- custom_exception + StdRandomDeviceRNG (false positive)

Zero mbedTLS / libcurl / ixws exception TDs = pure C-error or expected<T> paths (consistent with F129 / F153).

Phase C: static-link CryptoPP full exception hierarchy; keep /EHsc + /GR + post-link XOR-C4 over ThrowInfo/CatchableTypeArray; retain F73's VEH patcher if multi-TU LTCG.

Deferred: per-FuncInfo FH4 varint HandlerMap walk (520 entries). Not blocking Phase C.

Deliverables:
- 2026-11-29-F198-exception-types.md (final report)
- 2026-11-29-F198-exception-types-STATUS.md (this file)

No commits made. Binary closed. One-shot done.
