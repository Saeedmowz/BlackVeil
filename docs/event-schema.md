# Normalized event contract

Each JSON object is normalized before insertion. Required string fields must be nonempty and bounded. Timestamps are converted to UTC with millisecond precision. Unrecognized event kinds and negative or non-integer byte counts are rejected.

| Field | Type | Required | Description |
|---|---|---|---|
| id | string | yes | Unique identifier (1–100 characters; letters, numbers, underscore, colon, period, hyphen) |
| timestamp | timezone-aware ISO 8601 string | yes | Observation timestamp |
| kind | string | yes | Supported event kind |
| actor | string | yes | Identity associated with the event |
| host | string | yes | Observing system |
| source | string | yes | Origin context, e.g. address or service ID |
| resource | string | no | Target system or object, defaults to "-" |
| bytes_out | integer | no | Observed outbound bytes, defaults to 0 |
| metadata | object | no | Optional context, maximum 4 KiB serialized |

Supported kinds: `auth.failure`, `auth.success`, `identity.privilege_grant`, `data.read`, `network.egress`, `endpoint.process`, `system.info`.

For the sensitive-read detection, set `metadata.classification` to `sensitive` only if the source has classified the object.

## API

| Method | Path | Response |
|---|---|---|
| GET | /api/health | Version and status |
| GET | /api/dashboard | Counts, hourly activity, findings, incidents and ledger health |
| GET | /api/incidents | All reconstructed investigations |
| GET | /api/incidents/{id} | Investigation and linked events |
| GET | /api/incidents/{id}/export | Full JSON evidence bundle |
| GET | /api/events?q=&kind=&offset=&limit= | Search and paginated event results |
| GET | /api/rules | Detection logic and weights |
| GET | /api/evidence | Ledger verification and latest append entries |
| POST | /api/ingest | Inserted and duplicate counts |

Batch requests accept a JSON array, `{"events":[...]}` or a single event object. A conflicting duplicate ID returns HTTP 400 and rolls back the entire batch. Identical normalized events are idempotent. Request sizes and batch lengths are bounded.
