# F158 STATUS — DONE

FINAL deliverable: [`2026-11-29-F158-game-hooks.md`](2026-11-29-F158-game-hooks.md).

Scope delivered:
- 3 Caesar+5 encoded names located + decoded in `.data` (byte-cited VAs)
- Full RTTI signatures recovered: `void OnTeleport(RBX::Instance*)`, `void ForceDefaultCursor(bool)`, `void SetGameMenuOpen(bool)`
- `std::_Func_impl_no_alloc<lambda,...>` wrapper pattern confirmed for all three
- F77 "prefix stays plain" claim corrected — Caesar encoding is inconsistent across TypeDescriptor storage sites
- Dual `type_info` vftbl pointers noted (`0x180485b63` + `0x180435b78`) — possible dual-CRT link

Not walked (RE chain obfuscated or budget-blocked):
- CompleteObjectLocator RVAs for the lambda TypeDescriptors do NOT appear anywhere in the image (0 hits on all three) — lambda classes have no own vtable, which is expected.
- Full scan for `_Func_impl_no_alloc<>` wrapper TypeDescriptor RVAs → vtables → `_Do_call` → lambda body VAs deferred to a raw-file (Python `pefile`) pass; REA MCP hit response-budget + provider-timeout limits on bulk byte searches mid-fork.
