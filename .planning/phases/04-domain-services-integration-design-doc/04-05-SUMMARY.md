---
phase: 04-domain-services-integration-design-doc
plan: 05
subsystem: infra
tags: [docker-compose, seed, readme, ops]
requires: [{phase: "04-domain-services-integration-design-doc/04", provides: "seeded demo data + the running services"}]
provides:
  - "docker-compose full topology (gateway, auth, pdp, user, expense, postgres, redis + one-shot seed) — docker compose up, no manual steps"
  - "README quickstart + runnable demo flows + the 3 guarantees + architecture overview"
affects: []
tech-stack: {added: [], patterns: ["one-shot seed service (service_completed_successfully)", "seed-first migration ownership"]}
key-files: {created: [README.md], modified: [deploy/docker-compose.yml]}
key-decisions:
  - "one-shot seed runs goose Up authoritatively; auth/pdp/user/expense depends_on seed:service_completed_successfully — fixes the concurrent-migration race"
  - "ordering: postgres+redis → seed → auth+pdp → user+expense → gateway; no manual steps (OPS-01)"
  - "README demo flows derive the approver email from the token (seed uses a tenant-uuid fragment) so they run unmodified (OPS-03)"
requirements-completed: [OPS-01, OPS-03]
coverage:
  - {id: D1, description: "docker compose up brings up the full slice + auto-seed with no manual steps; gateway /healthz 200; demo flows run unmodified (live-smoke verified)", requirement: "OPS-01", verification: [{kind: manual_procedural, ref: "live docker compose up: seed exit 0, /healthz 200, login→create→list→approve(200)→over-limit(403)→audit verified", status: pass}], human_judgment: true, rationale: "full-stack container orchestration + human-run demo flows"}
  - {id: D2, description: "README documents setup + demo flows + the 3 guarantees", requirement: "OPS-03", verification: [{kind: manual_procedural, ref: "README.md checklist: quickstart + 4 demo flows + guarantees + architecture", status: pass}], human_judgment: true, rationale: "doc-only checklist"}
---

## Accomplishments
Full docker-compose topology (8 services incl. a one-shot seed) brought up live: fixed a concurrent-migration race (seed-first ownership via service_completed_successfully), and verified end-to-end — seed exited 0, gateway /healthz 200, and the README demo flows ran unmodified through the real chain (admin login → create → list → approver approve 200 ALLOW → over-limit 403 DENY → audit trail with request_id). This is the live full-stack proof that cashes the Phase 1-4 manual-pending UAT items. README documents the demo flows + the 3 guarantees + architecture.
