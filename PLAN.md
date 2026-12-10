# PLAN — sql-kit ledger

| ID | Milestone | Status | Evidence |
|---|---|---|---|
| Q0 | v3 codec core: startup, simple query, auth builders, backend parser | done | v0.1.0: golden vectors from an independent reference (python) |
| Q1 | Extended query protocol: Parse/Bind/Execute/Describe/Sync builders + backend counterparts | todo | needed by any real driver |
| Q2 | SCRAM-SHA-256 verifier (client side) | todo | SASL messages already parsed |
| Q3 | Connection state machine over a transport trait | todo | runtime-agnostic: implement over exec-driver when S1 lands |
| Q4 | Pool + prepared statement cache | todo | estate.data envelope if it persists state |
| Q5 | Consumer + publish gates | todo | e.g. ledger-pg |

## Resume block

Next action: Q1 (extended query protocol) or Q3 once executor accept lands.
