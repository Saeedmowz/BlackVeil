# BlackVeil

A local workbench for investigating security events. BlackVeil takes normalized logs, runs a small set of detection rules, groups related activity into incidents and keeps an integrity-checkable record of the original events.

This is a personal cybersecurity portfolio project, not a production SIEM.

## Run locally

Python 3.11 or newer. No third-party Python packages are required.

```sh
python -m blackveil.server
```

Open http://127.0.0.1:8080.

The first run loads a synthetic dataset of 448 events. There are four investigations to explore, including one that combines an authentication anomaly, a privilege grant, sensitive data access and an unusual transfer.

To try the interface without starting a server, open `docs/index.html` in a browser. It's a read-only demo built from the same dataset and detection engine.

An empty database can be created with:

```sh
python -m blackveil.server --db lab.sqlite3 --empty
```

Docker is also supported:

```sh
docker compose up --build
```

The Compose service is published on loopback and runs as a non-root user.

## How it works

```
                         +----------------+
JSONL / REST ----------> | Validate event |
                         +--------+-------+
                                  |
                                  v
                         +----------------+
                         | SQLite ledger  |----> Export / verify
                         +--------+-------+
                                  |
                                  v
                         +----------------+
                         | Detection      |
                         | rules          |
                         +--------+-------+
                                  |
                                  v
                         +----------------+
                         | Group signals  |
                         | by actor/time  |
                         +--------+-------+
                                  |
                                  v
                            Workbench
```

The engine normalizes timestamps to UTC before storage and sorts observations by timestamp and ID before running the rules. This prevents event arrival order from changing the detection results.

Repeated signals involving the same actor are grouped into a session. A new session starts after more than 30 minutes without a signal. Each distinct rule contributes its weight once, with a maximum score of 100. The score is for triage, not an estimated probability of compromise.

### Detection rules

| Rule | Condition | Weight |
|---|---|---:|
| BV-1001 | Five failed sign-ins within five minutes | 18 |
| BV-1002 | Sign-in success within ten minutes of a failure burst | 27 |
| BV-1003 | Explicit privileged role grant | 25 |
| BV-1004 | Four sensitive reads within ten minutes | 22 |
| BV-1005 | Outbound transfer of at least 50 MiB | 30 |

An individual match is not enough to conclude that someone is compromised. The investigation view makes the underlying observations available so that an analyst can review them rather than relying on the score alone.

## Import events

See [the event schema](docs/event-schema.md) for the accepted fields and API endpoints.

```sh
python -m blackveil.cli ingest examples/events.jsonl
```

The HTTP endpoint accepts the same logical format:

```sh
curl -X POST http://127.0.0.1:8080/api/ingest \
  -H 'Content-Type: application/json' \
  -d '{"events":[{"id":"lab-event-01","timestamp":"2026-12-30T15:00:00Z","kind":"auth.success","actor":"demo","host":"lab-gateway","source":"192.0.2.10"}]}'
```

A repeated event ID with identical normalized data is ignored. A conflicting ID or invalid event causes the batch to roll back.

## Evidence integrity

Every event is stored with a SHA-256 digest of the previous digest and the current canonical event. To verify the current database:

```sh
python -m blackveil.cli verify
```

An investigation can be exported as JSON from the interface. The export includes the source events and the complete ledger snapshot.

```sh
python -m blackveil.cli verify INC-example-evidence.json
```

For a stronger check, record the ledger head and event count separately, then compare the exported snapshot with those values:

```sh
python -m blackveil.cli verify exported-evidence.json \
  --expected-head <saved-head> --expected-count <saved-count>
```

The chain alone cannot prevent someone with database access from rewriting the entire ledger or truncating its tail. Independent checkpoints are necessary if those cases need to be detected. The checks also do not establish the truth of the original source observations.

## Repository structure

```
blackveil/          Python application and detection engine
web/                Browser views and assets
tests/              Detection, storage and API tests
examples/           Sample JSONL records
scripts/            Standalone demo generator
docs/               Static demo, event schema and threat model
```

## Tests

```sh
python -m unittest discover -s tests -v
node --check web/app.js
node tests/test_demo.mjs
```

The test suite covers time windows, actor separation, duplicate handling, transactional rollback, ledger tampering, exports and local HTTP access. CI checks Python 3.11–3.13.

Regenerate the static preview after changing the interface or demo events:

```sh
python -m scripts.build_demo
```

To host the static demo on GitHub Pages, select the repository's main branch and `/docs` folder as the publishing source.

## Limitations

- The server is intended for one local operator. It has no authentication, TLS, multi-tenant isolation or production log collectors.
- Rules use fixed thresholds and heuristic ATT&CK mappings. They need tuning for other environments.
- Detections are recalculated on request. This is fine for a small lab, but not suitable for high-volume telemetry without incremental processing.
- The demo is read-only. Its ledger verification result comes from the Python-generated snapshot.
- Incident state is derived from events rather than stored as an editable case workflow. IDs may change when historical evidence is ingested.

Do not expose the local server publicly. Only ingest authorized telemetry. The synthetic examples use documentation-only IP addresses and fictional identities.

See [the threat model](docs/threat-model.md) for the specific security controls and assumptions.

## License

MIT
