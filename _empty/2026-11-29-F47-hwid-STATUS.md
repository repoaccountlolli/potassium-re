COMPLETE 2026-11-29 fork F47 (HWID collection sites)

Deliverable: 2026-11-29-F47-hwid.md

Verdict: Potassium HWID stack at rest = minimal 4-primitive (GetVolumeInformationW + DeviceIoControl + GetComputerNameA + registry read). Heavy HWID absent (no MAC via IPHlpAPI, no SMBIOS, no WMI, no TPM, no NtQuery*). All 15 CPUID (0F A2) sites are MSVC CRT __cpu_features_init, not identity collection.
