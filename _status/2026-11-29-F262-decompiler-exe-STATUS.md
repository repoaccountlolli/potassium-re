---
fork: F262
target: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Decompiler.exe
size: 2,788,352 bytes
started: 2026-11-30
---

# F262 plan — Decompiler.exe posture + Potassium.dll relation

1. PE header + data dirs + imports (plaintext / obfuscated) + exports + TLS CB + CFG + security cookie via `mcp__rea__inspect_macho` / `inspect_binary_layout` / `inspect_pe_imports`.
2. Entry point disassembly — prologue, flow to runtime init or custom unpacker, detect Enigma/VMProtect posture.
3. Relation to Potassium.dll — LoadLibrary / GetModuleHandle / ordinal references; shared sections; strings `Potassium.dll`.
4. IPC surface — strings scan for `\\.\pipe\`, `Local\`, `Global\`, `CreateFileMappingW`, `CreateNamedPipeW`, `RegisterWindowMessageA`.
5. Monaco editor integration — WebView2 (`WebView2Loader`, `WebViewHost`, `edge://`) vs CEF (`libcef`, `cef_sandbox`) vs plain HTML/HWND host; byte-cite imports.
6. Licensing surface — HTTPS URLs, HWID APIs (`GetAdaptersInfo`, `GetVolumeInformationW`, `IWbemServices`), BCrypt / RSA constants, license-key patterns.
7. data/settings/tabs/user.bin — classify magic bytes + first 64 bytes of each; user.bin as hex only.

Deliverables:
- FINAL: `2026-11-29-F262-decompiler-exe.md` ≤300 lines with evidence sections.
- Byte-cite every RVA / file-offset / string.
