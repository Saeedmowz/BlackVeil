# Threat model

## Boundary and assets

BlackVeil is a single-operator, local analysis workstation. Assets are raw normalized telemetry, investigation evidence, the ledger head and exported bundles. The browser and Python process run in the operator's trust boundary. SQLite is not a tamper-proof external authority.

## Defensive controls

| Threat | Control | Residual risk |
|---|---|---|
| Malformed or oversized input | Strict schema, bounded strings/metadata/body/batch, atomic validation | Valid but misleading observations |
| Duplicate or conflicting event IDs | Unique constraint, content comparison, transactional rollback | Source-side fabricated IDs |
| SQL injection | Parameterized database queries | Not a replacement for DB authorization |
| HTML/script injection via telemetry | Escape all dynamic content before template rendering; strict CSP on local server | Future UI changes require review |
| Path traversal | Resolve and confine asset paths to web root | Only approved static assets should be in web root |
| Cross-origin writes or DNS rebinding | Loopback binding, Host/Origin checks, JSON-only POST, no CORS grants | Local processes remain trusted; no authentication |
| Ledger payload edits or deletion in the middle | SHA-256 chain verification | Complete rewrite and tail truncation require an independent checkpoint |
| Container compromise | Non-root container, dropped capabilities, read-only root filesystem in Compose | Host, image and operator still trusted |

## Deliberate exclusions

- No network probing, exploit execution or active response.
- No remote deployment; no authentication or TLS.
- No claims of real threat attribution or complete forensic admissibility.
- No claim that hash links are digital signatures or proof of source authenticity.

## Responsible evaluation

Run the synthetic lab, review the incident logic and test intentional changes to a disposable database. Do not alter original evidence or ingest sensitive production telemetry into an untrusted workstation.
