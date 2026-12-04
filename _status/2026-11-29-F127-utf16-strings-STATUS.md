# F127 STATUS — UTF-16LE strings (XOR-0xC4) — DONE

**Result:** 43 UTF-16LE XOR-C4 strings in `.rdata` (len ≥ 3). 37 real + 6 scanner noise. F64's "144" counted len-≥-2 (2,036 of 2,079 = byte-coincidence noise).

**Six clusters:** 4 dynamic DLL names (`iphlpapi.dll`, `security.dll`, `secur32.dll`, `kernel32`), 6 path prefixes (`\\?\`, `\\?\UNC\`, `\\?\GLOBALROOT`, etc.), 10 Windows cert-store + Schannel SSP display name (`CurrentUser`, `LocalMachine`, `Root`, ..., `Microsoft Unified Security Protocol Provider`), 4 SSPI auth packages (`NTLM`, `Negotiate`, `Kerberos`, `WDigest`), 12 POSIX ctype classes (`alnum`..`xdigit`), 1 UCRT locale (`!x-sys-default-locale`).

**Phase C takeaway:** corroborates F43 (schannel active), confirms hidden `LoadLibraryW` fallback for 3 DLLs not in IMPORT, zero Luau/Roblox/Potassium wide-strings. Full report: `2026-11-29-F127-utf16-strings.md`.
