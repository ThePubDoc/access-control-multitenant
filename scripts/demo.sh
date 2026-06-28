#!/usr/bin/env bash
# One-command demo of the multi-tenant access-control flow.
#
#   bash scripts/demo.sh
#
# It logs in, creates a user, runs the ABAC approve (allow + deny), and proves
# the three guarantees (tenant isolation, forged-token rejection, no-token).
# No variables for you to manage. Needs: the stack running + python3 (preinstalled).

set -uo pipefail
cd "$(dirname "$0")/.."                     # repo root (so docker compose finds the file)
GW="http://localhost:8081"
COMPOSE="docker compose -f deploy/docker-compose.yml"

# tiny JSON field reader (python3 is on every mac — no jq needed)
field() { python3 -c "import sys,json;print(json.load(sys.stdin).get('$1',''))" 2>/dev/null; }

pass=0; fail=0
check() { # name  actual  expected  note
  if [ "$2" = "$3" ]; then printf '  %-16s %s  PASS  %s\n' "$1" "$2" "${4:-}"; pass=$((pass+1))
  else                     printf '  %-16s %s  FAIL (expected %s)  %s\n' "$1" "$2" "$3" "${4:-}"; fail=$((fail+1)); fi
}

echo "Multi-tenant access-control demo"
echo "================================"

# 0. is the stack up?
if [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$GW/healthz" 2>/dev/null)" != "200" ]; then
  echo "Stack is NOT running. Start it first:"
  echo "    $COMPOSE up -d --build"
  exit 1
fi
echo "  stack ............ UP"

# 1. tenant ids (from the one-shot seed log)
TID=$($COMPOSE logs seed 2>&1  | grep -oE '"slug":"acme","tenant_id":"[0-9a-f-]+"'   | grep -oE '[0-9a-f-]{36}')
TIDB=$($COMPOSE logs seed 2>&1 | grep -oE '"slug":"globex","tenant_id":"[0-9a-f-]+"' | grep -oE '[0-9a-f-]{36}')
if [ -z "$TID" ]; then echo "  could not find seeded tenants — is the seed done? ($COMPOSE logs seed)"; exit 1; fi

# 2. tokens
ATOK=$(curl -s -X POST "$GW/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d '{"tenant_slug":"acme","email":"admin@acme.test","password":"acme-admin-password"}' | field access_token)
APE="approver@${TID: -12}.demo.test"
PTOK=$(curl -s -X POST "$GW/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"tenant_slug\":\"acme\",\"email\":\"$APE\",\"password\":\"approver-demo-password\"}" | field access_token)
[ -n "$ATOK" ] && echo "  login ............ ok" || { echo "  login ............ FAILED"; exit 1; }

# 2b. make the demo idempotent: reset the within-limit expense to 'pending' so a
#     re-run shows the ALLOW path again (earlier runs may have approved it).
$COMPOSE exec -T postgres psql -U postgres -d access_control -q \
  -c "UPDATE expenses SET status='pending' WHERE tenant_id='$TID' AND amount=500;" >/dev/null 2>&1

# 3. expense ids
EXP=$(curl -s "$GW/api/v1/tenants/$TID/expenses" -H "Authorization: Bearer $ATOK")
WITHIN=$(echo "$EXP" | python3 -c "import sys,json;print(next(e['id'] for e in json.load(sys.stdin)['expenses'] if e['amount']==500))" 2>/dev/null)
OVER=$(  echo "$EXP" | python3 -c "import sys,json;print(next(e['id'] for e in json.load(sys.stdin)['expenses'] if e['amount']==5000))" 2>/dev/null)

echo "--------------------------------"
# 4. the flow
check "create user"  "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$GW/api/v1/tenants/$TID/users" -H "Authorization: Bearer $ATOK" -H 'Content-Type: application/json' -d "{\"email\":\"newhire-$RANDOM@acme.test\"}")" 201 "(admin creates a user)"
check "approve 500"  "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$GW/api/v1/tenants/$TID/expenses/$WITHIN/approve" -H "Authorization: Bearer $PTOK")" 200 "(within limit -> allow)"
check "approve 5000" "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$GW/api/v1/tenants/$TID/expenses/$OVER/approve"   -H "Authorization: Bearer $PTOK")" 403 "(over limit  -> deny)"
check "cross-tenant" "$(curl -s -o /dev/null -w '%{http_code}' "$GW/api/v1/tenants/$TIDB/users" -H "Authorization: Bearer $ATOK")" 403 "(acme token, globex path)"
check "forged token" "$(curl -s -o /dev/null -w '%{http_code}' "$GW/api/v1/tenants/$TID/users" -H 'Authorization: Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.')" 401 "(alg=none rejected)"
check "no token"     "$(curl -s -o /dev/null -w '%{http_code}' "$GW/api/v1/tenants/$TID/expenses")" 401 "(unauthenticated)"

echo "================================"
if [ "$fail" -eq 0 ]; then echo "All $pass checks passed ✅"; else echo "$pass passed, $fail FAILED ❌"; exit 1; fi
