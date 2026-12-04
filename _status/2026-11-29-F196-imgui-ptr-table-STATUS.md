STATUS: COMPLETE

F196 — 64KB blob @ 0x180470000 271-entry ptr table decode.

Binary: Potassium.dll (SHA256 e3a333...) — closed.

Finding: F65's "271-entry ptr table" imprecise; real blob is 64 KiB XOR-0xC4-obfuscated static arena with 4 regions:
  R1 0x0000..0xE7FF  — stb_compress stream (ImGui ProggyClean font + atlas)
  R2 0xE800..0xEFFF  — Win32 API/DLL name table (with anti-grep 1-byte DLL name corruption "intdll.dll" / "ernel32.dll")
  R3 0xF000..0xF878  — true ptr+struct table: 22 ImGui color format strings + 5 pow10 float consts + 11 ImGui handler VAs + 15 regex POSIX class triples + 80-byte ctype mask + 25 STL regex locale handler VAs + inline STL/Luau/HTTP/WS/TLS vocab
  R4 0xF880..0xFFFF  — WebSocket RFC 6455 close-reason + banner strings

Real pointer-shaped slots that resolve to .rdata/.text VAs ≈ 118 (not 271; F65 counted packed inline-string bytes as spurious qword VAs).

Key version strings found: IXWebSocket 11.4.6, mbedTLS 3.6.2, Dear ImGui 1.89+ (color editor format table fingerprint), Microsoft STL 14.4x (VS2022 17.11+ regex_traits table shape).

Phase-C implication: whole blob can be dropped from runtime.dll — all content (ImGui UI, regex, WS, TLS vocabulary) belongs to corvus_external Tauri shell. Anti-grep DLL-name 1-byte flip trick is portable.

Cross-fork: confirms F65 ID, F77 (IXWebSocket+mbedTLS classes), F120 (VS2022), F50 (no Roblox strings), F121 (no Instance binding), F23 (handler VAs in std::regex init cluster).

Files:
  - 2026-11-29-F196-imgui-ptr-table.md (final; this folder)
  - scratchpad\F196_blob_raw.bin (64 KiB raw bytes)
  - scratchpad\F196_blob_xor_c4.bin (64 KiB XOR-C4 decoded)

No commits. No code changes. Fork complete.
