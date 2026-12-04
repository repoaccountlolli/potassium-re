---
fork: F157
status: DONE
started: 2026-11-29
finished: 2026-11-29
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
scope: CExplorer class deep walk - RTTI, vtable methods, host datamodel walk evidence, ScriptContext tie
---

# F157 - CExplorer class walk - DONE

Deliverable: `2026-11-29-F157-cexplorer.md`

## Findings (byte-cited)

1. `CExplorer` (Caesar `HJcuqtwjw`) appears in exactly 2 places in Potassium.dll — both inside RTTI TypeDescriptor name strings in `.data` at `0x1804e119d` and `0x1804e96c6`.
2. Both sites are lambda-type RTTI descriptors nested inside `void CExplorer::Render(void)`. Hit 1 is the lambda itself (`<lambda_30>` in `CExplorer::Render`). Hit 2 is `std::_Ref_count_resource<RBX::Instance*, <lambda_30>>` — the shared-ptr control block wrapping a pointer to a Roblox DataModel Instance, with the lambda as custom deleter.
3. **Confirms CExplorer walks the host DataModel tree**: `RBX::Instance*` IS the Roblox tree-node pointer. Render() holds owning refs to Instance pointers via shared_ptr. Mental model: Instance-tree explorer UI panel.
4. No direct `.?AV<CExplorer>@@` / `.?FA<HJcuqtwjw>@@` TypeDescriptor emitted — class is non-polymorphic (no virtuals, no vtable at rest). vtable walk impossible on the static image; non-Render methods, if any, are inlined or stripped from RTTI reach.
5. **ScriptContext tie NOT byte-cited**. No `ScriptContext` / Caesar `XhwnuyHtsyjcy` xrefs in the Render descriptor scope. Tie is inferred one hop (`RBX::Instance::GetService("ScriptContext")`), which lives in packed code.

## Tie to posture-match pivot

Orthogonal to `Plans/2026-11-29-potassium-copy-pivot.md` §2 (YARA-invisibility + cb-install + print). CExplorer is Potassium product UX surface; CorvusExec's equivalent belongs in `corvus_external/` Tauri UI, not the runtime DLL.

## Evidence IDs

All in deliverable §8. Primary: `ev_b8ce992e668bc220bcdf5c8c32629c6d9e623f7ee843def59d88d288a098d466` (2 Caesar hits), `ev_e6125affc04868085d1cc2050e73657292e5d2225f6e53b370cd74bd752027d2` (hit 1 name byte-decode), `ev_867d3eab738331e8bd71abbb4c3c880224822e022e096a479a5153aaa9190f53` (hit 2 name byte-decode).
