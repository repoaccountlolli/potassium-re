# F143 STATUS — cb-install trio reconciliation

**Status**: IN_PROGRESS
**Scope**: Enumerate `mov [reg+0x6F8], rax` (7 sites), `mov [reg+0x6B8], rax` (14 sites), `mov [reg+0x6A8], 0` (3 sites), cross-match to find which trio(s) share `reg` + proximity, verify `reg` chains to Luau global_State (not libcurl Curl_easy).
**Started**: 2026-11-29
