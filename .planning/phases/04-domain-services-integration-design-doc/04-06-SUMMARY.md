---
phase: 04-domain-services-integration-design-doc
plan: 06
subsystem: docs
tags: [design-doc, diagrams, mermaid, tradeoffs]
requires: [{phase: "04-domain-services-integration-design-doc/05", provides: "the shipped, running system the doc describes"}]
provides:
  - "docs/DESIGN.md (~1000 lines) — all required sections, accurate to the shipped code"
  - "the 3 mandated tradeoffs argued (in-house vs OPA/Cedar; shared-DB+RLS vs schema-per-tenant; service JWTs vs mTLS/SPIFFE)"
  - "3 Mermaid diagrams (architecture flowchart + login sequence + cross-service authorized-call sequence)"
affects: []
tech-stack: {added: [], patterns: ["design doc written last, grounded in shipped code"]}
key-files: {created: [docs/DESIGN.md], modified: []}
key-decisions:
  - "single docs/DESIGN.md, Mermaid inline (GitHub-native, version-controlled) (D-11/D-12)"
  - "org hierarchy documented as a v1.x extension with schema sketch (design-doc-only, D-13); async audit + request_id-cross-PDP noted honestly"
  - "every load-bearing value (cache key shape, kids, audiences, NULLIF GUC, FORCE RLS) spot-checked against the shipped files"
requirements-completed: [DOC-01, DOC-02, DOC-03]
coverage:
  - {id: D1, description: "DESIGN.md covers all required sections (HLD, authn/authz flows, isolation, AC model, S2S, APIs/data models, scalability, security/compliance, operations)", requirement: "DOC-01", verification: [{kind: manual_procedural, ref: "section-coverage checklist — all 10+ present", status: pass}], human_judgment: true, rationale: "doc-only checklist"}
  - {id: D2, description: "3 Mermaid diagrams (architecture + login + cross-service sequence), consistent with the code", requirement: "DOC-02", verification: [{kind: manual_procedural, ref: "3 mermaid blocks, real ports/endpoints", status: pass}], human_judgment: true, rationale: "visual / GitHub render"}
  - {id: D3, description: "the 3 mandated tradeoffs each argued (both sides + decision + upgrade path) + API examples", requirement: "DOC-03", verification: [{kind: manual_procedural, ref: "OPA/Cedar, schema-per-tenant, mTLS/SPIFFE all argued", status: pass}], human_judgment: true, rationale: "doc-only checklist"}
---

## Accomplishments
The graded deliverable: docs/DESIGN.md (~1000 lines) covering all required sections, grounded in the shipped code (cache key shape, kids, audiences, NULLIF GUC, FORCE RLS, deny-overrides — all spot-checked). The 3 mandated tradeoffs are each argued with both sides + the chosen decision + the upgrade path (in-house vs OPA/Cedar/Zanzibar; shared-DB+RLS vs schema-per-tenant; service JWTs vs mTLS/SPIFFE). 3 Mermaid diagrams (architecture + login + cross-service authorized-call). Org hierarchy + async audit documented as honest deferrals.
