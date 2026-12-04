# F80 STATUS — nlohmann::json v3.12.0 scan

**DONE** 2026-11-29 fork F80.

Deliverable: `2026-11-29-F80-njson.md` (adjacent).

Key findings:
- nlohmann::json ABI v3.12.0 confirmed via plain-text MSVC RTTI (2 classes: `parse_error`, `exception`) in .data
- Other 4 exception classes (`invalid_iterator`, `type_error`, `out_of_range`, `other_error`) dead-code-eliminated — no RTTI, only `invalid_iterator` survives as a literal string in the XOR-C4 pool
- Full nlohmann error-message vocabulary byte-cited inside XOR-0xC4 pool at `.rdata:0x180485c70`
- BSON/UBJSON binary serializer linked (not just DOM)
- **Collateral**: Google Trust Services WE1 intermediate CA PEM embedded in same pool — pinned CA for HTTPS to Google-signed backend. Flagged for follow-up fork (outside F80 scope).
