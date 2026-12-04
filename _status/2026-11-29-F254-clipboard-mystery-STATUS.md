---
date: 2026-11-29
scope: F254 FUN_18027e8d0 clipboard mystery
status: DONE
---

Mystery resolved in 2026-11-29-F254-clipboard-mystery.md. The "missing copy" is `lstrcpyW`, hashed site 5 of 9 in the function (F163's inventory window only covered 5 of the 9 walker calls and conflated site 23 with site 22 due to arg-register similarity between lstrcpyW and GlobalUnlock). Full 9-walker chain enumerated: OpenClipboard → GlobalAlloc → EmptyClipboard → GlobalLock → **lstrcpyW** → GlobalUnlock → SetClipboardData → CloseClipboard → GlobalFree. All byte-cited from read_function_instructions evidence ev_1e316028153fa58651880727942c5750756cbb8cccfbf1a205db7886dd096a17.

UNC-name binding (setclipboard vs variant) left as open thread for parent — budget consumed.
