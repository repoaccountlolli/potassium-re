# F118 — string-hashset storage — STATUS: DONE

Fork F118 complete 2026-11-29.

Deliverable: `2026-11-29-F118-hashset-storage.md` (~ 250 lines).

Headline:
- Header struct ≤ 0x40 bytes, stored in BSS `.data` slot (e.g. `0x1804e9880`, 22 refs)
- Entry stride 16 B: {key_ptr:8, key_len:4, value_u32:4}
- Backing arrays HEAP-allocated lazily on first Insert (callers gate on `header+0x28 != 0`)
- FNV-1a → Fibonacci → `>> cap_shift` lookup matches F15/F97 byte-for-byte
- 23+ instances of the hashset primitive across binary — HOT reusable template
- Entry does NOT persist hash — recomputed at lookup. Constant-time memcmp at `0x180388b80`

Binary closed.
