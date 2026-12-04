# gap09 — RobloxEncoder opcode permutation (PARTIAL)

Status: PARTIAL. Permutation table / switch / XOR constant NOT found. Blocked by REA session instability and by the COL not being located.

## Target
- File: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
- SHA256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233` (verified, matches brief)
- Size 10,548,736 bytes; PE x86_64; image base `0x180000000`
- Sections (REA search_bytes block list): `.text` 0x180001000-0x1803eadff, `.rdata` 0x1803eb000-0x1804dd7ff, `.data` 0x1804de000-0x1804f90e7, `.pdata` 0x1804fa000-0x18051abff, `.reloc` 0x18051c000-0x1805223ff

## Verified bytes

### TD name @ 0x1804e9830 (read_bytes, 48 bytes, complete=true)
```
2e 3f 41 56 57 74 67 71 74 63 4a 73 68 74 69 6a 77 40 40 00
00 00 00 00 78 5b 43 80 01 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 2e 3f 41 56 47 64 79 6a
```
- `2e 3f 41 56` = `.?AV` (plain, not encoded)
- bytes 4..16 (13 bytes) = letters, decoded with -5 mod 26 (case preserved): `R o b l o x E n c o d e r`
- bytes 17..18 = `40 40` = `@@` (non-letters, unchanged by the shift)
- byte 19 = `00` terminator

**Decoded name: `.?AVRobloxEncoder@@`**

This does NOT match the brief's expected `.?AVRobloxEncoder@Luau@@`. The `Luau` namespace component is absent from these bytes. Either the class is in the global namespace, or the namespace sits elsewhere. Not resolved.

- bytes 0x18..0x1F = `78 5b 43 80 01 00 00 00` = LE qword `0x000000018043_5b78` = VA `0x180435b78`. In image range. Role not verified (could be a vftable/pointer field; not confirmed).
- bytes 0x28..0x2F = `.?AV` + encoded `Byte` (decodes to `ByTe`-class name, shift -5) — a second, adjacent TD name. Not the target. Not analyzed further.

### Plain RVA32 of TD search
`search_bytes "30 98 4e 00"` (RVA of VA 0x1804e9830, little-endian) over all initialized blocks (5,375,288 bytes searched, complete=true): **0 matches**.
Consistent with the COL's TD-RVA field being XOR-C4 encoded (F274), so the plain-RVA search cannot find the COL. XOR key not recovered.

## Not done (blocked)
- COL location (XOR-C4 key needed, or a different anchor).
- vftable VA for RobloxEncoder.
- `encode` slot-1 target + `procedure_pseudo_code`.
- Permutation mechanism (table / switch / XOR const).
- Hex dump of permutation, decoded map, gap list.

## REA session notes
- `open_binary` with MSYS path `/c/Users/...` failed (path became `C:\c\Users\...`). Use `C:/Users/...` form.
- First `read_bytes` at 0x1804e9830 hung 1800 s, then the session was dropped (`No app is open`). Re-open + retry succeeded. Second read at 0x1804e9858 in the same batch failed with `resource_constraint` (response budget). Fine as single-call reads.
- `close_binary` run after the work above; no snapshot saved.

## Next steps (for whoever picks this up)
1. Recover the XOR-C4 key / decode stub. F212 master-index says the decode stub is in outer Potassium.exe Rust (gap list item 1), so the key may not be derivable from this DLL alone.
2. Alternative anchor: find vftable by shape (ptrs to `.text`, slot 0 dtor) near the TD, or search for the byte pattern of the upstream Luau `BytecodeEncoder` vftable base (virtual `encode` slot 1).
3. Only after the vftable is found: `procedure_pseudo_code` on slot-1 target, look for 256-byte table index / switch / `xor al, imm`.
4. Confirm whether the `Luau` namespace is missing from the TD name (check `@Luau` string xrefs and the adjacent `Byte` TD) before using the RTTI name in any claim.

## Byte-cite discipline
Every value above is from a tool result in this session. No table, constant, or opcode mapping is claimed. The opcode list in the brief is not verified against this binary.
