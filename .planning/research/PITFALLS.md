# Pitfalls Research

**Domain:** Multi-tenant access control / IAM system (Go, RBAC+ABAC, Postgres+RLS+pgxpool, Redis decision cache, JWT, REST/JSON over HTTP)
**Researched:** 2026-06-26
**Confidence:** MEDIUM (cross-verified from OWASP, PortSwigger, PostgreSQL docs, community post-mortems)

---

## Critical Pitfalls

### Pitfall 1: RLS Bypass via `SET` Instead of `SET LOCAL` with pgxpool

**What goes wrong:**
When using PostgreSQL RLS with a connection pool (pgxpool or pgbouncer), the application sets the tenant context with `SET app.current_tenant = $1` (session-scoped). Because pgxpool reuses connections across requests, the next request that acquires the same connection inherits the previous request's tenant context. Every RLS policy that reads `current_setting('app.current_tenant')` silently filters on the wrong tenant. No error is raised. The bug only manifests under concurrent load, making it invisible in single-user testing.

**Why it happens:**
Developers copy examples that use `SET` (permanent for the session) rather than `SET LOCAL` (rolled back when the transaction ends). The difference is one word, but the security implication is a full tenant data leak.

**How to avoid:**
Always use `SET LOCAL app.current_tenant = $1` and execute it inside the same database transaction as your queries. Never set tenant context in a connection pool `OnAcquire` hook using `SET`. In pgxpool, wrap every handler in an explicit transaction and run `SET LOCAL` as the first statement inside that transaction:

```go
tx, _ := pool.Begin(ctx)
defer tx.Rollback(ctx)
tx.Exec(ctx, "SET LOCAL app.current_tenant = $1", tenantID)
// ... queries here ...
tx.Commit(ctx)
```

Also configure pgxpool in **transaction mode** (not session mode) when using PgBouncer as a proxy layer. Statement pooling mode breaks `SET LOCAL` entirely.

**Warning signs:**
- Tests pass but only hit a single tenant
- No integration test that fires two concurrent requests for different tenants on the same pool
- RLS policy uses `current_setting()` but application code uses bare `SET`

**Phase to address:** Auth/IAM foundation phase — before any service writes a data query

---

### Pitfall 2: Table Owner / BYPASSRLS Silently Disables RLS

**What goes wrong:**
RLS is enabled on a table but the application connects as the table's owner (the role used to run migrations). PostgreSQL silently ignores all RLS policies for the owner. Every query returns all rows across all tenants with zero error or warning.

**Why it happens:**
A single database role is used for both migrations and application queries, which is the default in many setups. Developers see RLS "working" in manual tests (connected as a restricted role), but the application process runs as the owner.

**How to avoid:**
Create two roles: `migrations_user` (owner, runs schema changes) and `app_user` (non-owner, used by the application at runtime). Apply `ALTER TABLE <name> FORCE ROW LEVEL SECURITY` to force policy enforcement even for the owner role. Never use a `SUPERUSER` or `BYPASSRLS` role for application connections.

```sql
ALTER TABLE expenses FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON expenses TO app_user;
```

**Warning signs:**
- `DATABASE_URL` in the application and in migrations use the same user
- No `FORCE ROW LEVEL SECURITY` clause on tenant-scoped tables
- RLS policies exist but no test verifies they block cross-tenant reads

**Phase to address:** Database/schema setup phase — add a test that queries as `app_user` from a different tenant and asserts zero rows returned

---

### Pitfall 3: JWT `alg=none` and Algorithm Confusion

**What goes wrong:**
Many JWT libraries historically accept tokens with `"alg": "none"` — treating them as valid unsigned tokens. A separate attack: if the server uses RS256 (asymmetric), an attacker switches the header to HS256 (symmetric) and signs the token using the server's **public key** as the HMAC secret. Libraries that derive the verification algorithm from the token header rather than from a server-side allowlist verify the forged signature successfully.

**Why it happens:**
Developers call `jwt.Parse(token, keyFunc)` where `keyFunc` returns the public key regardless of the `alg` field in the header, trusting the token to declare its own algorithm.

**How to avoid:**
Always pass an explicit algorithm allowlist at parse time and never derive the algorithm from the token:

```go
// golang-jwt/jwt v5 — explicit algorithm enforcement
token, err := jwt.ParseWithClaims(raw, &Claims{}, keyFunc,
    jwt.WithValidMethods([]string{"RS256"}),
    jwt.WithExpirationRequired(),
    jwt.WithAudience("auth-service"),
)
```

Reject any token whose `alg` header is not in the allowlist before calling keyFunc.

**Warning signs:**
- `jwt.Parse` called without an `algorithms` or `validMethods` constraint
- Public key material committed or embedded in source; JWKS endpoint not used
- No unit test that verifies a token with `alg=none` or `alg=HS256` is rejected by an RS256 endpoint

**Phase to address:** Auth/IAM foundation phase — JWT issuance and validation are the first things built

---

### Pitfall 4: JWT `tenant_id` Not Re-Validated Per Service

**What goes wrong:**
The API gateway validates the JWT and extracts `tenant_id`, then forwards it as a request header (`X-Tenant-ID: <value>`). Downstream services trust this header without verifying it came from the JWT. Any internal caller (or an attacker who reaches the internal network) can forge an arbitrary `X-Tenant-ID` header and access any tenant's data.

**Why it happens:**
The mental model of "the gateway already checked it" is appealing for simplicity. Developers avoid repeating JWT parsing in every service.

**How to avoid:**
Distribute the JWT validation library as a shared Go package. Every service validates the full JWT (signature + `exp` + `aud` + `iss`) independently. The gateway may do a pre-check to fail fast, but each service re-validates. Extract `tenant_id` from the validated claims struct — never from a raw header that could be spoofed.

**Warning signs:**
- Services read `r.Header.Get("X-Tenant-ID")` without JWT validation
- Only the gateway imports the JWT library; domain services do not
- No test that sends a request to a domain service directly (bypassing the gateway) with a forged tenant header

**Phase to address:** Auth/IAM foundation phase + per-service authz library phase

---

### Pitfall 5: Missing `aud` (Audience) Validation Enables Cross-Service Token Replay

**What goes wrong:**
A user JWT issued for the Expense service is accepted by the User Management service because neither validates the `aud` claim. An attacker or confused client can present a token issued for one service to a completely different service and gain access.

**Why it happens:**
`aud` validation is optional in many JWT library defaults. Developers focus on signature and expiration but skip audience.

**How to avoid:**
Every service is issued a unique audience identifier (e.g., `"expense-service"`, `"user-management-service"`). The JWT must include the target service in its `aud` claim. Each service rejects any token whose `aud` does not contain its own identifier. For service-to-service tokens, scope the `aud` to exactly one downstream service.

**Warning signs:**
- JWT claims struct has no `Audience` field or it is never checked
- `aud` is not set during token issuance
- A token issued for one service successfully authenticates to another

**Phase to address:** Auth/IAM foundation phase — enforce at issuance and validation

---

### Pitfall 6: No Permission Staleness Handling (Leaking Stale Roles in Tokens)

**What goes wrong:**
A user's role is elevated in the database, but the user's existing access token still carries the old (lower) role claims. Worse: if permissions are encoded in the token, a revoked role remains in effect until the token expires. The inverse also happens: a demoted user retains elevated access until their token expires.

**Why it happens:**
Embedding permissions in the JWT payload avoids a database lookup on every request, but creates a staleness window equal to the token TTL.

**How to avoid:**
Do **not** embed permission sets in the JWT. Store only `user_id`, `tenant_id`, `session_id`, and a `roles` list (names only, not permission hashes). Resolve permissions live at the PDP using the Redis decision cache (TTL 60 seconds). When a role or policy changes, publish an invalidation event that deletes all affected cache keys. Keep access token TTL short (15 minutes maximum). Include a `jti` (JWT ID) and maintain a Redis revocation list that services check on each request.

**Warning signs:**
- Access token TTL is 24 hours or longer
- Permissions or policy results encoded in the JWT payload
- No cache invalidation path triggered by role/permission mutations
- No `jti` field in issued tokens

**Phase to address:** PDP/authz engine phase — define cache invalidation before implementing role mutation APIs

---

### Pitfall 7: Redis Decision Cache Missing Tenant ID in Key (Cross-Tenant Cache Poisoning)

**What goes wrong:**
The Redis cache key for an authorization decision is keyed on `user_id + resource + action` but not `tenant_id`. Two users with the same `user_id` value in different tenants (or the same user accessing resources from different tenants) collide on the same cache key. Tenant A's allow decision is served to tenant B's request.

**Why it happens:**
`user_id` alone feels unique; developers forget that user IDs may collide across tenants in a shared-DB model, or that the same user can exist in multiple tenants.

**How to avoid:**
Always compose cache keys as: `authz:{tenant_id}:{user_id}:{resource_type}:{resource_id}:{action}`. Never omit `tenant_id`. Use a key builder function enforced by the authz library so ad-hoc key construction is impossible.

```go
func decisionKey(tenantID, userID, resource, action string) string {
    return fmt.Sprintf("authz:%s:%s:%s:%s", tenantID, userID, resource, action)
}
```

**Warning signs:**
- Cache key construction happens inline in multiple places (no enforced builder)
- Cache key does not include `tenant_id`
- No test that populates a cache entry for tenant A and verifies tenant B gets a cache miss

**Phase to address:** PDP/authz engine phase — define key schema before the first cache write

---

### Pitfall 8: Stale Authz Decisions After Role/Policy Change (No Cache Invalidation)

**What goes wrong:**
An administrator revokes a user's `admin` role. The Redis decision cache still contains `ALLOW` decisions for that user. For up to the cache TTL (e.g., 5 minutes), the user continues to have admin access. For high-privilege actions (delete tenant, export all data), this window is unacceptable.

**Why it happens:**
TTL-only invalidation is simpler to implement than event-driven invalidation. Developers assume "5 minutes is fine" without considering the worst-case abuse scenario.

**How to avoid:**
Implement event-driven cache invalidation. When a role assignment changes, publish a `role.revoked` event. The PDP consumes the event and deletes (or tags as stale) all cache keys matching `authz:{tenant_id}:{user_id}:*`. Use Redis `DEL` with a key pattern scan, or a tag-based invalidation approach (store a version counter per user; cache key includes the version). For the take-home, a simple `DEL authz:{tenant_id}:{user_id}:*` on role mutation is sufficient and demonstrable.

**Warning signs:**
- Role mutation API does not call any cache invalidation function
- No invalidation test: mutate a role, then immediately check that the cache miss forces a fresh PDP evaluation
- Cache TTL is set to hours or is infinite

**Phase to address:** PDP/authz engine phase — invalidation path designed before role mutation API is built

---

### Pitfall 9: Confused Deputy — Service-to-Service Calls Without User Context Propagation

**What goes wrong:**
The Expense service calls the User Management service to retrieve user profile data as part of an expense report. The Expense service presents its own service token (`aud: user-management-service`, `sub: expense-service`). The User Management service authorizes based on the service identity alone and returns the user's full profile. The Expense service now has access to data beyond what the originating user was authorized to see — the service is a "confused deputy" acting beyond its mandate.

**Why it happens:**
Service-to-service calls are treated as inherently trusted. The originating user's authorization context is dropped at the first service boundary.

**How to avoid:**
Propagate the original user's JWT (or a derived delegation token) in every service-to-service call. The downstream service evaluates authorization against the user principal, not the calling service. Use a compound token approach: service token (authenticates the caller) + user token (authorizes the action). The downstream service checks both: the service is allowed to call this API, AND the user is allowed to see this resource.

**Warning signs:**
- The internal HTTP request includes only a service token and no user context
- Downstream services have authorization logic that only checks service identity
- No test that verifies a low-privilege user's service token cannot retrieve another user's private data via service-to-service call

**Phase to address:** Service-to-service security phase — define the token propagation contract in the HTTP middleware layer

---

### Pitfall 10: Unauthenticated Internal HTTP Calls

**What goes wrong:**
Services communicate over an internal network assumed to be trusted. No mTLS or service token is required. If any service is compromised or misconfigured (or if a developer's laptop can reach the internal port), an attacker can call any internal HTTP endpoint without authentication and access or mutate data across all tenants.

**Why it happens:**
Network-layer trust ("it's inside the VPC") replaces identity-layer trust. Developers defer service authentication as "something we'll add later."

**How to avoid:**
Every internal HTTP call carries a signed service JWT in the `Authorization` header. The receiving service validates: (1) JWT signature, (2) `iss` matches the expected service, (3) `aud` matches this service's identifier, (4) `exp` is not past. For the take-home PoC, use signed EdDSA service tokens with `iss` + `aud` binding as a stepping stone toward mTLS. Implement an HTTP middleware that enforces this on every inbound request.

**Warning signs:**
- The HTTP server has no authentication middleware on its router
- Service clients send requests with no `Authorization` header
- Tests call internal HTTP endpoints directly without any token

**Phase to address:** Service-to-service security phase

---

### Pitfall 11: Default-Allow Authorization (Implicit Permit)

**What goes wrong:**
The PDP evaluates ABAC policies and finds no matching rule for a given action. Instead of returning DENY, it returns ALLOW by default ("open world assumption"). Any resource or action not explicitly denied becomes accessible. A new API endpoint that forgets to register a policy is world-readable.

**Why it happens:**
Default-allow is the path of least resistance for development: new endpoints work without policy configuration. Developers add deny rules reactively.

**How to avoid:**
The PDP must implement a "closed world assumption": if no policy matches, the decision is DENY. Structure the policy engine as: evaluate all applicable rules → if any DENY matches, return DENY → if at least one ALLOW matches and no DENY, return ALLOW → otherwise DENY. Document this contract explicitly so every service that calls the PDP knows the default is closed.

**Warning signs:**
- PDP evaluation function returns `true` (allow) for an empty policy set
- No test for the "no matching policy" case
- Adding a new resource type is never accompanied by a policy definition

**Phase to address:** PDP/authz engine foundation — this is the first invariant to encode and test

---

### Pitfall 12: Privilege Escalation via Self-Role-Assignment

**What goes wrong:**
The role management API (`POST /tenants/{id}/users/{uid}/roles`) is authorized only by checking "is the caller authenticated?" A regular user calls this endpoint to assign themselves the `tenant-admin` role. No check verifies that the caller has authority to assign that specific role.

**Why it happens:**
The API checks that the caller is authenticated and belongs to the tenant, but does not check whether the role being assigned is at or below the caller's own privilege level.

**How to avoid:**
The role assignment API must be authorized through the PDP. The check is: `caller.roles contains admin` AND `assigned_role.level <= caller.max_role_level`. Implement a role hierarchy with numeric levels (e.g., viewer=1, editor=2, admin=3, owner=4). A caller can only assign roles strictly below their own level. Owner-level role assignment requires a separate, audited endpoint.

**Warning signs:**
- `POST /roles` handler checks only `tenant_id` match, not caller's role level
- No test where a `viewer` attempts to assign `admin` to themselves
- Role assignment API is not an audited event in the audit log

**Phase to address:** User management + role API phase — add an authz test before building the endpoint logic

---

### Pitfall 13: IDOR Across Tenants (Missing Tenant Scope on Resource Lookups)

**What goes wrong:**
`GET /expenses/{id}` fetches an expense by its primary key alone: `SELECT * FROM expenses WHERE id = $1`. Tenant B's user guesses Tenant A's expense ID and retrieves it. The database returns the row because there is no `AND tenant_id = $2` in the query.

**Why it happens:**
Every individual query seems like an obvious "of course I'd check that," which means it gets skipped. There is no systematic enforcement — developers rely on discipline.

**How to avoid:**
Establish a repository layer convention: every data access function takes `tenantID` as its first parameter, and every query includes `AND tenant_id = $1` as a mandatory predicate. Use RLS as a second layer (defense-in-depth), but do not rely on it as the only layer. Add a linter or code review checklist item: "Does this query include tenant_id?" Write a cross-tenant IDOR test for every resource endpoint.

**Warning signs:**
- SQL queries in handlers use only primary key: `WHERE id = $1`
- Repository functions do not require `tenantID` as a parameter
- No test that creates resource in tenant A and attempts read from tenant B

**Phase to address:** Every domain service phase — each service must include an IDOR isolation test

---

### Pitfall 14: Audit Log Leaking JWT Tokens / Secrets

**What goes wrong:**
The audit log records the raw `Authorization` header or the full JWT token string alongside each decision. An attacker who gains read access to audit logs (a much lower privilege than compromising auth infrastructure) can extract live tokens and replay them.

**Why it happens:**
Logging the full request context for debugging is convenient. The `Authorization` header gets included in a generic "log all headers" call.

**How to avoid:**
The audit log must never contain: JWT token strings, password fields, refresh tokens, API keys, or PII beyond what is needed for accountability. Log the `jti` (JWT ID) claim instead of the full token — this is a non-replayable opaque identifier that still links to the authentication event. Implement a structured `AuditEvent` type with explicit fields; do not log raw `http.Request` or header maps.

```go
type AuditEvent struct {
    Timestamp  time.Time
    TenantID   string
    ActorID    string
    SessionJTI string  // NOT the full token
    Action     string
    Resource   string
    Outcome    string  // ALLOW / DENY
    PolicyID   string  // which rule matched
}
```

**Warning signs:**
- `log.Info(request.Header)` or equivalent in any middleware
- Audit log entries contain strings longer than ~100 chars that look like JWTs (`eyJ...`)
- No explicit audit log schema; log is assembled from ad-hoc string formatting

**Phase to address:** Auth/IAM foundation phase — define the audit event schema before writing any auth middleware

---

### Pitfall 15: Non-Tamper-Evident Audit Logs

**What goes wrong:**
Audit logs are written to the same PostgreSQL database that application data lives in. An attacker (or insider) with database write access can delete or modify audit log entries covering their own actions. The audit log is useless for post-incident forensics.

**Why it happens:**
Co-locating audit logs with application data is convenient. The separation between "what happened" and "what the application stores" is not considered during early design.

**How to avoid:**
For the take-home: write audit events to an append-only table with no `UPDATE` or `DELETE` grants for the `app_user` role. Add a forward hash chain (each row hashes `prev_hash + event_data`) to detect gaps or mutations. Document in the design that production would use an immutable log store (CloudWatch Logs, Kafka with retention, WORM S3). The append-only constraint is demonstrable with a simple `REVOKE UPDATE, DELETE ON audit_events FROM app_user`.

**Warning signs:**
- Audit table has no restrictions on `UPDATE` or `DELETE`
- No tamper-detection mechanism (hash chain, sequence gap detection)
- Audit log and application data share the same role permissions

**Phase to address:** Auth/IAM foundation phase — lock down the audit table before the first audit event is written

---

## Technical Debt Patterns

| Shortcut | Immediate Benefit | Long-term Cost | When Acceptable |
|----------|-------------------|----------------|-----------------|
| Single DB role for migrations + app | Simpler setup | RLS silently bypassed for app; tenant leakage in production | Never |
| `SET` instead of `SET LOCAL` for tenant context | One less word to type | Context bleed across pooled connections; cross-tenant data leak | Never |
| Embed permissions in JWT payload | No PDP lookup per request | Stale permissions after role change; short TTL required | Only with TTL ≤5 min and immediate revocation via jti blacklist |
| Trust gateway X-Tenant-ID header in downstream services | Saves JWT re-parsing | Forgeable header; any internal caller can impersonate any tenant | Never in production; acceptable in isolated local-dev with no external access |
| TTL-only cache invalidation (no event-driven) | Simple to implement | Stale authz decisions for up to TTL after role revocation | Acceptable for low-privilege read actions; never for write/admin actions |
| Default-allow when no policy matches | New APIs work without config | Silent privilege escalation on unconfigured endpoints | Never |
| No audience binding on service tokens | Simpler token issuance | Token replay across services | Never; one-line fix |
| Logging full Authorization header | Easy debugging | Audit log becomes token store for attackers | Never in any environment |

---

## Integration Gotchas

| Integration | Common Mistake | Correct Approach |
|-------------|----------------|------------------|
| pgxpool + RLS | Using `SET` at session level or in `BeforeAcquire` hook | `SET LOCAL` inside each explicit transaction |
| pgxpool + RLS | Connecting as table owner or superuser | Separate `app_user` non-owner role + `FORCE ROW LEVEL SECURITY` |
| golang-jwt/jwt v5 | `jwt.Parse` without `WithValidMethods` | Always pass `jwt.WithValidMethods([]string{"RS256"})` |
| Redis authz cache | Key does not include `tenant_id` | Composite key: `authz:{tenant_id}:{user_id}:{resource}:{action}` |
| Internal service calls | No outbound auth credential | Attach service JWT via `req.Header.Set("Authorization", ...)` |
| Internal HTTP server | No inbound auth middleware | service-auth middleware on every server's router |
| Role mutation API | No cache invalidation on role change | `DEL authz:{tenant_id}:{user_id}:*` on every role assignment/revocation |
| Audit logging | `log.Info(req.Header)` logs JWT tokens | Structured `AuditEvent` with `jti` only, not full token |

---

## Performance Traps

| Trap | Symptoms | Prevention | When It Breaks |
|------|----------|------------|----------------|
| PDP called synchronously on every DB query (no cache) | Latency spikes under load; DB connection exhaustion | Redis decision cache with 60s TTL + event invalidation | ~100 RPS per service |
| Redis decision cache with no TTL | Stale authz decisions after role change persist indefinitely | Always set TTL; combine with event-driven invalidation | Any role change |
| Policy evaluation scanning all rules per request (no indexing) | PDP latency grows linearly with policy count | Index rules by (tenant_id, resource_type, action); evaluate matching rules only | >500 policies per tenant |
| JWT validation with RSA key re-loaded from disk on every request | CPU spike; file I/O on hot path | Cache parsed public key in process memory at startup; refresh on JWKS rotation only | >200 RPS |
| Audit write in the request hot path (synchronous) | P99 latency inflated by audit write | Write audit events to a buffered channel; flush asynchronously with guaranteed delivery | >500 req/s |

---

## Security Mistakes

| Mistake | Risk | Prevention |
|---------|------|------------|
| `alg=none` or algorithm confusion in JWT | Arbitrary token forgery, full system compromise | Allowlist `RS256` at parse time; use `WithValidMethods` |
| Missing `aud` validation on user and service tokens | Token replay across services and tenants | Each service validates `aud` matches its own identifier |
| `tenant_id` not in Redis cache key | Cross-tenant cache poisoning | Enforce key builder function; write a cross-tenant cache collision test |
| Default-allow in PDP | Silent privilege escalation on any unconfigured resource | Implement closed-world assumption: no matching policy = DENY |
| Self-role-assignment without hierarchy check | Any user can escalate to admin | Role assignment checks `caller.role_level > assigned_role.level` |
| JWT token string in audit log | Audit log = token replay database | Log `jti` only; structured audit event schema |
| Audit log writable by `app_user` | Insider can erase evidence of their own actions | Append-only table; revoke UPDATE/DELETE from `app_user` |
| Service token without `aud` binding | Token issued for service A accepted by service B | Every service token includes `aud: [target-service-id]` |
| Confused deputy: downstream service checks service identity only | Calling service can access data beyond the originating user's authorization | Propagate user JWT through service calls; downstream checks user identity |
| RLS on table owned by `app_user` without `FORCE ROW LEVEL SECURITY` | Table owner bypasses all RLS policies silently | `ALTER TABLE t FORCE ROW LEVEL SECURITY`; separate migration and app roles |

---

## "Looks Done But Isn't" Checklist

- [ ] **RLS isolation:** RLS is enabled and policies exist — verify `app_user` cannot SELECT rows from another tenant. Run `SET app.current_tenant = 'tenant-b'; SELECT COUNT(*) FROM expenses WHERE tenant_id = 'tenant-a'` as `app_user` — must return 0.
- [ ] **JWT alg enforcement:** JWT validation code exists — verify a token with `"alg":"none"` or `"alg":"HS256"` is rejected. Write a unit test with a crafted token.
- [ ] **Audience validation:** JWT parsing works — verify a token with `"aud":"other-service"` is rejected by `expense-service`. Write a cross-audience test.
- [ ] **Cache key tenant scoping:** Redis cache is used — verify a cache entry written for `tenant-a:user-1` is not returned for `tenant-b:user-1`. Write a cache isolation test.
- [ ] **Role invalidation:** Role assignment works — verify that after revoking a role, the next PDP lookup within 1 second returns DENY (not a cached ALLOW).
- [ ] **Privilege escalation block:** Role mutation API exists — verify a `viewer`-role user cannot call it to assign themselves `admin`.
- [ ] **Service token `aud` binding:** Service-to-service calls work — verify that the Expense service's token is rejected by User Management if the `aud` does not match.
- [ ] **Audit log integrity:** Audit events are written — verify `app_user` cannot `DELETE` or `UPDATE` rows in `audit_events`.
- [ ] **No secrets in audit log:** Audit events are structured — grep the audit table for strings matching `eyJ` (JWT base64 prefix). Must return zero rows.
- [ ] **IDOR prevention:** Resource lookup endpoints exist — write a test: create an expense in tenant A, attempt to fetch it from a tenant B session — must return 404 or 403.
- [ ] **Default-deny PDP:** PDP returns decisions — write a test with a resource type that has no policy registered — must return DENY.

---

## Recovery Strategies

| Pitfall | Recovery Cost | Recovery Steps |
|---------|---------------|----------------|
| SET vs SET LOCAL found in production | HIGH | Hotfix deploy; force pool reconnection (pgxpool `Reset()`); audit logs for cross-tenant queries in the window; notify affected tenants |
| Table owner bypass found in production | HIGH | Create `app_user` role, reassign `DATABASE_URL`, force app restart; run audit query to detect cross-tenant reads |
| JWT alg confusion actively exploited | CRITICAL | Rotate all signing keys; invalidate all active sessions; redeploy with fixed algorithm allowlist |
| Stale ALLOW in Redis after revocation | MEDIUM | Manually flush cache: `redis-cli --scan --pattern "authz:*" | xargs redis-cli del`; reduce cache TTL immediately |
| Audit log compromised (rows deleted) | HIGH | Reconstruct from application logs if hash chain broken; escalate to incident; deploy append-only constraint immediately |
| Privilege escalation via self-role-assignment | HIGH | Audit all role assignments for anomalies; revoke illegitimate assignments; deploy role-level check fix |

---

## Pitfall-to-Phase Mapping

| Pitfall | Prevention Phase | Verification |
|---------|------------------|--------------|
| SET vs SET LOCAL with pgxpool | Auth/IAM foundation | Integration test: two concurrent requests for different tenants on shared pool — no cross-leak |
| Table owner bypasses RLS | Database schema setup | `SELECT COUNT(*) FROM t WHERE tenant_id != current_setting('app.current_tenant')` as `app_user` — must return 0 |
| JWT alg=none / algorithm confusion | Auth/IAM foundation | Unit test: forged token with alg=none returns 401 |
| tenant_id not re-validated per service | Auth/IAM library phase | Unit test: service receives request with forged X-Tenant-ID header (no JWT) — returns 401 |
| Missing `aud` validation | Auth/IAM foundation | Unit test: token with wrong `aud` claim returns 401 |
| Stale permissions in JWT (long TTL) | Auth/IAM foundation | Access token TTL set to ≤15 min; test: post-expiry requests return 401 |
| Redis cache key missing tenant_id | PDP/authz engine phase | Cache isolation test: tenant A entry not returned for tenant B lookup |
| Stale authz after role change | PDP/authz engine phase | Invalidation test: revoke role → immediate PDP lookup → DENY returned |
| Confused deputy | Service-to-service security phase | Test: service token alone (no user JWT) to a user-scoped endpoint → 403 |
| Unauthenticated internal HTTP | Service-to-service security phase | Test: internal HTTP call without an Authorization header → 401 Unauthorized |
| Default-allow | PDP/authz engine foundation | Test: unregistered resource type → DENY |
| Self-role-assignment privilege escalation | User management + role API phase | Test: viewer assigns admin to self → 403 |
| IDOR across tenants | Every domain service phase | Per-service test: resource created by tenant A is 404 for tenant B |
| JWT token in audit log | Auth/IAM foundation | Grep audit_events for `eyJ` — zero rows |
| Non-tamper-evident audit log | Auth/IAM foundation | `app_user` attempts DELETE on audit_events — permission denied |

---

## Take-Home-Specific Traps

These are pitfalls specific to the submission context that lose grading points independent of technical correctness.

### Over-Scoping: Building All 7 Services Thinly

**What goes wrong:** Candidate builds skeleton stubs of all seven domain services but none demonstrate the core isolation guarantee. Graders cannot evaluate the actual access control mechanism because it is spread too thin.

**Prevention:** Build 2 domain services deeply (User Management + Expense). Each must have an IDOR isolation test. All 7 services are described in the design doc — only 2 need to run.

### No Runnable `docker-compose up`

**What goes wrong:** Graders cannot run the project. Partial setup instructions with "you'll also need Postgres and Redis running" fail the "executable" requirement. A project that does not run scores close to zero on the practical component regardless of code quality.

**Prevention:** `docker-compose up` must bring up: Postgres (with init SQL), Redis, the gateway, Auth/IAM service, User Management service, and Expense service. Include a `make seed` or init script that creates test tenants, users, and roles. Document the single command in the README first line.

### Under-Documenting Tradeoffs

**What goes wrong:** Design doc describes what was built but not what was consciously traded off (e.g., "we use in-house RBAC+ABAC instead of OPA because..."). Graders cannot distinguish informed decisions from ignorance.

**Prevention:** Every architectural decision in the design doc must have an explicit "Alternatives considered" and "Why not" section. Specifically address: OPA vs in-house PDP, Zanzibar/ReBAC vs RBAC+ABAC, separate-DB vs shared-DB+RLS, mTLS vs service JWTs.

### No Test for the Core Isolation Guarantee

**What goes wrong:** Unit tests cover happy paths. There is no test that directly verifies Tenant A cannot access Tenant B's data. Graders who look for "security-aware testing" find nothing.

**Prevention:** Write exactly these three tests and call them out in the README: (1) cross-tenant IDOR test per domain service, (2) JWT alg=none rejection test, (3) cache isolation test (tenant A's cached decision not served to tenant B).

### Weak README

**What goes wrong:** README describes the project in generic terms. Grader must read all source files to understand what was built.

**Prevention:** README must include in this order: (1) single command to run, (2) architecture diagram or ASCII art, (3) the 3 key security guarantees and where they are implemented, (4) how to run the isolation tests, (5) explicit tradeoff decisions.

---

## Sources

- [OWASP Multi-Tenant Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html)
- [Multi-Tenant Leakage: When RLS Fails in SaaS](https://medium.com/@instatunnel/multi-tenant-leakage-when-row-level-security-fails-in-saas-da25f40c788c)
- [PostgreSQL RLS in Practice — QueryPlane Blog](https://queryplane.com/blog/postgres-row-level-security-in-practice/)
- [AWS: Multi-tenant data isolation with PostgreSQL RLS](https://aws.amazon.com/blogs/database/multi-tenant-data-isolation-with-postgresql-row-level-security/)
- [PortSwigger Web Security Academy: JWT Attacks](https://portswigger.net/web-security/jwt)
- [JWT Vulnerabilities: alg none, Algorithm Confusion](https://www.graphnodesoftware.com/blog/jwt-vulnerabilities)
- [Curity: JWT Best Practices Checklist](https://curity.io/resources/learn/jwt-best-practices/)
- [Multi-Tenant Caching Strategies: Why Redis Alone Isn't Enough](https://okanyurt.medium.com/multi-tenant-caching-strategies-why-redis-alone-isnt-enough-hybrid-pattern-f404877632e5)
- [Cerbos: Service-To-Service Authorization](https://www.cerbos.dev/blog/service-to-service-authorization)
- [microservices.io: Authentication and authorization in microservices Part 2](https://microservices.io/post/architecture/2025/05/28/microservices-authn-authz-part-2-authentication.html)
- [Auth0: Token Best Practices](https://auth0.com/docs/secure/tokens/token-best-practices)

---

*Pitfalls research for: multi-tenant access control / IAM system (Go + RBAC+ABAC + Postgres/RLS + Redis + JWT + REST/JSON over HTTP)*
*Researched: 2026-06-26*
