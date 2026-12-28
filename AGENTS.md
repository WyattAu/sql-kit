# AGENTS.md — sql-kit

<!-- gen-agents-md v1 managed: begin (regenerate with scripts/gen-agents-md.py) -->
Generated 2026-12-10 from engineering-standards/estate.yml.

**What this is**: PostgreSQL v3 wire codec (frontend builders + backend parser).

| Registry | |
|---|---|
| area | conc |
| status | draft |
| crates.io | unpublished (publish gate pending) |
| site | n/a |
| docs tier | k |

**Canon**: validation ladder and invariants live in engineering-standards/
AGENTS.md; fleet rules in ~/.config/opencode/instructions/; key pattern
in the estate-keys skill. Dogfood before writing: `gh search code --owner WyattAu`.
<!-- gen-agents-md v1 managed: end -->

<!-- hand-authored: preserved on regeneration -->
## Hard rules

- No IO, no runtime, no dependencies in this crate: it is a codec.
- Every expected byte vector in tests must come from an independent reference
  (python hashlib/struct), never from running the code under test.
- The parser is incremental: `next_message` returns `Ok(None)` for partial
  buffers, never blocks, never assumes a full message is present.

## Known traps

- The 4-byte length in every message INCLUDES itself but excludes the type byte.
- `DataRow` length `-1` is SQL NULL, not empty bytes.

## Where the truth lives

| Concern | File |
|---|---|
| Hard rules and known traps | `AGENTS.md` |
| Plan of record | `PLAN.md` |
| Crate manifest | `Cargo.toml` |
| Transport implementation | `src/` |
| Test coverage | `tests/` |
| Supply chain evidence | `supply-chain/` |
