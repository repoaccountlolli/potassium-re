# F65 — STATUS: DONE

Verdict: the "encrypted 64KB blob" is XOR-0xC4 encoded ImGui UI payload — embedded font blob (likely ProggyClean compressed) + ImGui string/widget-ID table + Luau keyword table + 271-entry pointer table. **Not encrypted.** Same XOR-C4 scheme as the rest of .rdata.

Phase C: skip entirely (clone ships out-of-process Tauri UI, no in-process overlay needed).
