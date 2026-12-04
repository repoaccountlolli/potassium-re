---
date: 2026-11-29
fork: F249
status: IN_PROGRESS
scope: Registry key reads deep walk - Potassium.dll
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
---

# F249 STATUS

Started registry key read deep walk. Steps:
1. Prior fork context (F55 + F189) grepped
2. Open Potassium.dll in REA
3. Enumerate IAT advapi32 Reg* API resolver hashes
4. String hunt plain + XOR-C4 + UTF-16LE for every HK* prefix
5. Classify + byte-cite
