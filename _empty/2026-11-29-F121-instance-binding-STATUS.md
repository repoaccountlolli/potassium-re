# F121 — Instance/Roblox userdata binding STATUS

COMPLETE. Verdict NEGATIVE: Potassium carries **zero** Roblox-userdata-binding strings in `.rdata` at rest (plain ASCII OR XOR-C4). The `##Instances` hit is Dear ImGui overlay. Confirms hash-dispatch (F15 FNV-1a) + host-delegated userdata (F15 no Luau embed) as the binding mechanism. See `2026-11-29-F121-instance-binding.md` for full report.
