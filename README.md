# Multi-Tenant Access Control

An enterprise-grade access control system for a multi-tenant, microservices SaaS
platform. It provides authentication, fine-grained authorization (RBAC + ABAC),
strict tenant isolation, and secure service-to-service communication.

The non-negotiable guarantee: **a request from tenant A can never read or act on
tenant B's data**, and **every authorization decision — coarse role plus
fine-grained attribute/policy — is enforced consistently across services**. If
everything else fails, tenant isolation and authz correctness must hold.

> This repository is a runnable vertical slice plus a design document. The slice
> proves the core access-control mechanics end-to-end through a real stack;
> `docs/DESIGN.md` (the full design doc with diagrams and tradeoffs) carries the
> breadth the production system would need.

---

## Quickstart

One command brings up the entire stack and seeds two demo tenants — **no manual
steps**:

```bash
docker compose -f deploy/docker-compose.yml up --build
```

All services run from a **single shared image** (`access-control-multitenant:local`):
the Dockerfile compiles every `cmd/*` binary in one pass (the dependency tree is
built once), and each service selects its binary via `command: ["/app/<service>"]`.
Only the `auth` service carries `build:`; the rest reference the same image tag, so
`docker compose build` (and `up --build`) builds the image **exactly once** — no
six-way parallel compile, which keeps the build within a memory-constrained Docker
VM. (If a build ever runs short on memory, give Docker Desktop more RAM or build the
one image first with `docker compose -f deploy/docker-compose.yml build`.)

Startup is healthcheck-gated and ordered:

```
postgres + redis  ->  seed (one-shot: migrates + seeds, then exits 0)
                  ->  auth + pdp  ->  user + expense  ->  gateway
```

A one-shot `seed` service runs `cmd/seed` once (idempotent): it owns the
authoritative migration step, populates the demo data, and exits 0 — it is not a
long-running service. The application services (auth, pdp, user, expense) wait for
the seed to complete before they boot, so the schema is applied exactly once (no
concurrent-migration race) and the demo data is present before the gateway comes
up. By the time the `gateway` is healthy, the full slice is up and the demo flows
below run unmodified.

Wait until the gateway is up, then sanity-check it:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8081/healthz
# -> 200
```

To watch the seed run:

```bash
docker compose -f deploy/docker-compose.yml logs seed
# -> "seed: tenant ready (with demo fixtures + expenses)" x2, then "seed: done (idempotent)"
```

Tear everything down (including the Postgres volume) when finished:

```bash
docker compose -f deploy/docker-compose.yml down -v
```

`make up` / `make down` wrap these two commands.

### Service ports / URLs

| Service   | Address                  | Role                                                              |
|-----------|--------------------------|-------------------------------------------------------------------|
| gateway   | http://localhost:8081    | Public REST edge. **All client traffic goes here.** Validates user tokens, applies coarse RBAC + the tenant guard, mints audience-bound service tokens, and calls the domain services over HTTP/JSON. |
| auth      | http://localhost:8080    | Login / refresh / revoke, user JWKS, and the policy-admin (PAP) surface. Fronted by the gateway (do not call it directly in the demo). |
| pdp       | http://localhost:9090    | Policy Decision Point — read-only `POST /v1/authz/check` (RBAC + ABAC) over the versioned decision cache. |
| user      | http://localhost:9091    | User Management domain service (`/v1/users`) — user lifecycle + role assignment, fine-grained authz on every request. |
| expense   | http://localhost:9092    | Expense domain service (`/v1/expenses`) — create/list/approve, with the ABAC approval-limit decision. |
| postgres  | localhost:5432           | Tenant-scoped data (PostgreSQL, FORCE row-level security). |
| redis     | localhost:6379           | Token/session blocklist + the short-TTL versioned authz decision cache. |

> If a host port is already taken, edit the `ports:` mapping in
> `deploy/docker-compose.yml` (e.g. publish the gateway on `18081:8081`) and use
> the new host port in the demo flows below.

### Seeded demo data

The seed provisions **two isolated tenants**, `acme` and `globex`. Each gets:

| Principal           | Email (tenant `acme`)                  | Password                   | Roles                          |
|---------------------|----------------------------------------|----------------------------|--------------------------------|
| Tenant admin        | `admin@acme.test`                      | `acme-admin-password`      | `tenant_admin` (+ `member`)    |
| Demo approver       | `approver@<tid12>.demo.test` (derived) | `approver-demo-password`   | `approver` (inherits `member`) |

The tenant admin has a fixed, slug-based email. The **demo approver's** email is
derived from the tenant's id — `approver@<last-12-chars-of-tenant-uuid>.demo.test`
— because the seed builds it from the freshly generated tenant id, so it differs
per run. Flow 3 below computes it automatically from the token, so you never type
it by hand.

The approver carries two server-resolved ABAC attributes: `department=sales` and
`approval_limit=1000`. Each tenant is also seeded with two demo expenses in the
`sales` department: one **within limit (amount 500)** and one **over limit
(amount 5000)**. The `globex` tenant mirrors this exactly (admin `admin@globex.test`,
approver `approver@<globex-tid12>.demo.test`).

> All credentials above are **dev-only seed values**, never production secrets.

---

## Architecture

A client only ever talks to the **gateway**. The gateway is a stateless REST edge
that authenticates the user, applies a coarse role pre-filter and a tenant guard,
then forwards the request as an **HTTP/JSON** call to a domain service — minting a
fresh, **audience-bound** service token for that single hop. The domain service
verifies that token (rejecting anything not bound to it), runs the **authoritative
fine-grained authorization check** against the PDP, and persists under PostgreSQL
**row-level security** scoped to the caller's tenant. The whole stack speaks JSON
over HTTP (chi/`net/http`) end-to-end; the S2S security lives in the audience-bound
service JWT, not in the transport.

```
client ──HTTP──> gateway ──HTTP (Authorization: Bearer aud-bound svc JWT)──> user / expense
                   │                                          │
                   │  validate user JWT                       │  verify aud==self (ServiceAuthMiddleware)
                   │  coarse RBAC + tenant guard              │  PEP ── POST /v1/authz/check ──> pdp
                   │  mint OBO service token                  │  persist under RLS (tenant-scoped)
                   ▼                                          ▼
                 auth (login/JWKS)                        postgres (FORCE RLS) + redis (cache)
```

Authorization is layered defense-in-depth:

- **Coarse RBAC at the gateway** is a fast pre-filter (route → required role).
- **The tenant guard at the gateway** compares the `{tid}` in the URL path to the
  `tenant_id` claim in the user's token — a token for tenant A can never address a
  tenant-B path.
- **Fine-grained authz in the domain service** is the authority: every request calls
  the PDP's `POST /v1/authz/check`, fail-closed (a DENY — or any PDP transport fault
  — becomes a `403` at the edge).
- **Row-level security in PostgreSQL** is the last line: every tenant-scoped table
  forces RLS on a per-transaction tenant GUC, so even a logic bug cannot leak
  across tenants.

### Services

| Service     | Entry point   | Responsibility |
|-------------|---------------|----------------|
| **gateway** | `cmd/gateway` | Stateless edge (DOM-01): reverse-proxies the public auth routes, publishes a merged two-key JWKS, validates user tokens, enforces coarse RBAC + the tenant guard, mints per-backend service tokens, calls the backends over HTTP/JSON, and re-maps the downstream HTTP status → a `{error, message, request_id}` envelope (never forwarding the backend body). |
| **auth**    | `cmd/auth`    | Login / refresh / revoke (Ed25519-signed JWTs), the user JWKS, and the policy-admin (PAP) for role/permission/policy definitions. |
| **pdp**     | `cmd/pdp`     | Read-only Policy Decision Point (`POST /v1/authz/check`): evaluates RBAC roles + ABAC attribute/policy rules and returns ALLOW/DENY with the matched policy, behind a versioned Redis decision cache. |
| **user**    | `cmd/user`    | User Management domain service (`/v1/users`): list/get/create/deactivate users + role assignment, with a privilege-escalation guard. Authoritative fine-grained check on every request. |
| **expense** | `cmd/expense` | Expense domain service (`/v1/expenses`): create (→ pending), list, and approve. Approve sources the amount/department from the **persisted row**, so a client cannot understate an amount to clear the limit. |
| **seed**    | `cmd/seed`    | One-shot idempotent demo-data populator (runs at `docker compose up`, then exits). |
| **healthcheck** | `cmd/healthcheck` | Tiny static probe binary baked into the shared image — does a `GET /healthz` and exits 0 only on a 200 (the distroless runtime has no shell/curl/wget). |

All seven binaries above are compiled into one shared image; each container runs its
own binary via `command:`. There is no per-service image and no `ENTRYPOINT` — the
image is role-agnostic.

The complete design — high-level design, authn/authz flows, isolation strategy,
the RBAC + ABAC model, S2S security, data models, scalability/reliability, and the
three mandated tradeoffs (in-house RBAC+ABAC vs OPA/Cedar; shared-DB + RLS vs
schema-per-tenant; service JWTs vs mTLS/SPIFFE) — lives in
[`docs/DESIGN.md`](docs/DESIGN.md), with architecture and sequence diagrams as
embedded Mermaid.

---

## Demo flows

**Fastest — one command** (logs in, creates a user, runs the ABAC allow + deny, and
proves the three guarantees, printing a PASS/FAIL table; idempotent, no `jq` needed):

```bash
bash scripts/demo.sh
```

The manual curl flows below do the same thing step by step. They run **unmodified**
against the seeded stack, using the gateway on `http://localhost:8081`, the `acme`
tenant, and the seeded principals. `jq` is used to extract tokens and ids from JSON
responses.

> The tenant id is a UUID embedded in the access token's `tenant_id` claim (not the
> slug). Every flow below decodes it from the token, so you never need to look it up
> manually.

### 0. Helpers

```bash
GATEWAY=http://localhost:8081

# decode_claim <jwt> <claim> — base64url-decode the JWT payload and read one claim
decode_claim() {
  printf '%s' "$1" | cut -d. -f2 | tr '_-' '/+' \
    | { read -r p; printf '%s' "$p$(printf '%*s' $(( (4 - ${#p} % 4) % 4 )) '' | tr ' ' '=')"; } \
    | base64 -d 2>/dev/null | jq -r ".$2"
}
```

### 1. Login (acme tenant admin)

```bash
ADMIN_TOKEN=$(curl -s -X POST "$GATEWAY/api/v1/auth/login" \
  -H 'Content-Type: application/json' \
  -d '{"tenant_slug":"acme","email":"admin@acme.test","password":"acme-admin-password"}' \
  | jq -r .access_token)

TID=$(decode_claim "$ADMIN_TOKEN" tenant_id)
echo "tenant id = $TID"
```

Expected: a 200 with `{access_token, refresh_token, token_type:"Bearer"}`.
**Authz exercised:** credential authentication; the token carries the tenant id +
coarse roles the gateway and PDP read.

### 2. User CRUD via the gateway (admin)

Create a user — only the new user's attributes; the tenant and actor come from the
validated token, never the body:

```bash
NEW_USER=$(curl -s -X POST "$GATEWAY/api/v1/tenants/$TID/users" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"email":"newhire@acme.test","status":"active"}')
echo "$NEW_USER"            # -> 201, {"id":"...","email":"newhire@acme.test",...}
UID=$(echo "$NEW_USER" | jq -r .id)
```

```bash
# List users -> 200
curl -s "$GATEWAY/api/v1/tenants/$TID/users" -H "Authorization: Bearer $ADMIN_TOKEN" | jq

# Get the new user -> 200
curl -s "$GATEWAY/api/v1/tenants/$TID/users/$UID" -H "Authorization: Bearer $ADMIN_TOKEN" | jq

# Assign the 'member' role -> 200 {"assigned":true}
curl -s -X POST "$GATEWAY/api/v1/tenants/$TID/users/$UID/roles" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"role_name":"member"}' | jq

# Deactivate the new user -> 200 {"deactivated":true}
curl -s -X DELETE "$GATEWAY/api/v1/tenants/$TID/users/$UID" -H "Authorization: Bearer $ADMIN_TOKEN" | jq
```

**Authz exercised:** coarse RBAC at the gateway (admin user-ops require
`tenant_admin`), the tenant guard (`$TID` must equal the token's `tenant_id`), then
the User service's authoritative per-request `CheckPermission`. Role assignment also
runs the privilege-escalation guard server-side (the caller may not grant a role
above their own, and cannot modify their own roles).

### 3. Expense lifecycle + the ABAC headline (admin creates/lists, approver approves)

The seeded policy splits the expense actions by role: the **tenant admin** can
create and list expenses (RBAC `*:*`), while only the **approver** — who carries
the `department=sales` and `approval_limit=1000` ABAC attributes — may *approve*,
and only within those attributes. This flow uses both principals to show the
RBAC + ABAC split end-to-end. (The admin token `$ADMIN_TOKEN` and tenant id `$TID`
come from flow 1.)

Log in as the demo approver. Its email is derived from the tenant id (see "Seeded
demo data") — compute it from `$TID` so this runs unmodified:

```bash
APPROVER_EMAIL="approver@${TID: -12}.demo.test"

APPROVER_TOKEN=$(curl -s -X POST "$GATEWAY/api/v1/auth/login" \
  -H 'Content-Type: application/json' \
  -d "{\"tenant_slug\":\"acme\",\"email\":\"$APPROVER_EMAIL\",\"password\":\"approver-demo-password\"}" \
  | jq -r .access_token)
```

Create an expense **as the admin** (department + amount only — never a tenant id,
creator, or status; those are server-controlled):

```bash
curl -s -X POST "$GATEWAY/api/v1/tenants/$TID/expenses" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"department":"sales","amount":250}' | jq      # -> 201, status "pending"
```

List expenses **as the admin** and pick out the two seeded ones (amounts 500 and
5000):

```bash
EXPENSES=$(curl -s "$GATEWAY/api/v1/tenants/$TID/expenses" -H "Authorization: Bearer $ADMIN_TOKEN")
WITHIN_ID=$(echo "$EXPENSES" | jq -r '.expenses[] | select(.amount==500)  | .id')
OVER_ID=$(echo  "$EXPENSES" | jq -r '.expenses[] | select(.amount==5000) | .id')
echo "within-limit=$WITHIN_ID  over-limit=$OVER_ID"
```

> The approver may *only* approve: `GET`/`POST` on `/expenses` with the approver
> token returns **403** (the PDP grants it `expense:approve` and nothing else).
> Approval itself is the approver's job below.

**Approve the within-limit expense as the approver → 200 (ALLOW):**

```bash
curl -s -o /dev/null -w '%{http_code}\n' \
  -X POST "$GATEWAY/api/v1/tenants/$TID/expenses/$WITHIN_ID/approve" \
  -H "Authorization: Bearer $APPROVER_TOKEN"
# -> 200   (amount 500 <= limit 1000 AND subject.department == resource.department)
```

**Approve the over-limit expense as the approver → 403 (DENY):**

```bash
curl -s -X POST "$GATEWAY/api/v1/tenants/$TID/expenses/$OVER_ID/approve" \
  -H "Authorization: Bearer $APPROVER_TOKEN" | jq
# -> 403   {"error":"...","message":"...","request_id":"..."}
# amount 5000 > limit 1000. The amount is read from the PERSISTED ROW, not the
# request, so a client cannot understate it to bypass the limit. The denial reason
# never leaks the amount value.
```

> The **admin** cannot approve either: `POST .../approve` with `$ADMIN_TOKEN`
> returns **403**, because the admin lacks the `department` / `approval_limit`
> attributes the ABAC policy requires — coarse `*:*` RBAC does not satisfy a
> fine-grained attribute rule.

**Authz exercised:** the ABAC approval-limit policy — `subject.department eq
@resource.department` AND `resource.amount lte @subject.approval_limit` — evaluated
by the PDP against the row's attributes. This is the headline expense demo: the same
caller, the same action, two outcomes, decided entirely by attributes.

### 4. Show the audit trail

Every decision is written append-only to `audit_events`, correlated by
`request_id`. Read it directly from Postgres (the superuser bypasses RLS for this
read-only inspection):

```bash
docker compose -f deploy/docker-compose.yml exec postgres \
  psql -U postgres -d access_control -c \
  "SELECT action, verdict, resource_type, reason, request_id, created_at
     FROM audit_events
    ORDER BY created_at DESC
    LIMIT 10;"
```

You will see the `expense.approve` ALLOW row (with the matched policy) and the
over-limit DENY row (whose reason never contains the amount), plus the `login` and
`user.*` rows from the flows above — each tagged with the `request_id` that ties the
edge request to the PDP decision to the service action.

### 5. Run the guarantee tests

```bash
make test                                  # full suite (real Postgres + Redis via testcontainers)
go test ./test/e2e/...                     # just the end-to-end guarantee suite
```

---

## The three security guarantees

These are the acceptance gate. Each is proven through the **real stack**
(in-process gateway + auth + pdp + user + expense over real Postgres + Redis via
testcontainers), and each pairs the negative case with a positive control so a
blanket-deny bug cannot pass it. They live in the `test/e2e` package.

| Guarantee | What it proves | How to run |
|-----------|----------------|------------|
| **Cross-tenant isolation (IDOR)** | A tenant-A token addressing a tenant-B resource is denied across **both** the user and expense services and **both** enforcement paths — the gateway tenant-guard (403 at the edge) and a direct mis-tenant'd HTTP call (blocked by RLS → 404) — while the legitimate same-tenant call succeeds. | `go test ./test/e2e/ -run TestCrossTenantIDOR` |
| **`alg=none` rejection** | A forged token with `"alg":"none"` is rejected end-to-end through the gateway with a 401 **before any service is reached**, while a properly signed token is accepted. Closes the classic algorithm-substitution bypass. | `go test ./test/e2e/ -run TestAlgNoneRejected` |
| **Cache isolation** | A role change in tenant A (via the PAP) does **not** produce a stale ALLOW for a different user in tenant B — the versioned decision-cache key isolates tenants and invalidates correctly. | `go test ./test/e2e/ -run TestCacheIsolation` |

Run all three at once:

```bash
go test ./test/e2e/ -run 'TestCrossTenantIDOR|TestAlgNoneRejected|TestCacheIsolation' -v
```

---

## Running the tests

| Command          | What it runs |
|------------------|--------------|
| `make test`      | Full suite including integration + e2e tests against real Postgres + Redis (testcontainers). Requires Docker. |
| `make test-short`| Unit-only fast subset (no containers). |
| `make build`     | `go build ./...` |
| `make lint`      | `golangci-lint run ./...` |

The end-to-end suite (`go test ./test/e2e/...`) boots the gateway, auth, pdp, user,
and expense as in-process `httptest` servers over real Postgres + Redis containers,
driving real HTTP through the gateway and the real HTTP PEP → PDP (`POST
/v1/authz/check`) + RLS underneath — the same boundaries the compose stack
exercises, but deterministic and runnable in `go test`.

---

## Repository layout

```
cmd/            service entry points: gateway, auth, pdp, user, expense, seed, healthcheck
internal/       gateway edge, auth, authz (PEP), domain services, platform (db, jwt, config, logging)
migrations/     goose SQL migrations (roles, audit, RBAC, expenses, ...)
Dockerfile      one shared multi-stage image — compiles every cmd/* binary in a single pass
deploy/         docker-compose topology + initdb role bootstrap
test/e2e/       full-stack harness + the three guarantee tests
docs/           DESIGN.md (full design document with diagrams + tradeoffs)
keys/           dev-only Ed25519 signing keys (production mounts secrets)
```
