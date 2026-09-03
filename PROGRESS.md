# Progress

- 2026-09-03 senses | Spec 2 ingest door: :18702, EXTERNAL taint, durable queue | done | POST /v1/senses/event behind the shared local token (401 before the body is read), taint stamped as a constant so no adapter can ask for a weaker one, and a SQLite queue with lease/ack at-least-once drain and 60 s dedup on (source, kind, sha256(payload)); 31 tests green, stdlib only. | 1a2cd9e
