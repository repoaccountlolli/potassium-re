---
status: DONE
scope: Potassium.dll — PE header, Rich header, LoadConfig/TLS decode, resource, string-leak census
finished: 2026-11-30
deliverable: 2026-11-29-F241-build-metadata.md
---

Summary:
- SHA256 `e3a3338...`, size 10,548,736 — confirmed
- TimeDateStamp 2026-11-11 23:00:09 UTC
- LinkerVersion 14.51 (link.exe build 36260 = VS 2022 ~17.15 per Rich header)
- 14 Rich @comp.id pairs; multi-toolset (libs 17.9/17.10/17.12, Potassium TUs 17.14, final linker 17.15)
- Debug directory XOR-C4'd → PDB path destroyed, no CodeView record
- LoadConfig XOR-C4'd: real SecurityCookie VA 0x1804DECC0; GuardCFCheckFunctionPointer 0x1803EBFF0; GuardFlags=0x100 (CF_INSTRUMENTED only); GuardCFFunctionCount=0
- TLS XOR-C4'd: AddressOfCallBacks 0x1803F3418 (NON-ZERO — TLS callbacks live at image load)
- DllCharacteristics 0x0160 (no CFG bit)
- Resource = 1 empty RT_MANIFEST 0x91 bytes (<assembly></assembly>)
- VS_VERSION_INFO: absent
- String census: ZERO "Potassium" hits in ANY encoding (plain, UTF-16, XOR-C4, Caesar+5); zero paths/dates/times/PDBs
- Corrections: Plan §2 TLS/CFG/SecurityCookie entries partially wrong; posture table in deliverable
