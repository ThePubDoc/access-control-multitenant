package e2e

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

// requireJSON unmarshals raw into dst, failing the test with the raw body on a
// decode error (so a malformed gateway response is legible in the failure).
func requireJSON(t *testing.T, raw []byte, dst any) {
	t.Helper()
	require.NoError(t, json.Unmarshal(raw, dst), "decode response body: %s", string(raw))
}

// mintServiceToken mints an audience-bound service token over the stack's OBO
// ServiceSigner. It is the DIRECT-HTTP seam: a test mints a service token for some
// tenant + audience and presents it straight to the user/expense service via
// Stack.directBackend, bypassing the gateway, to prove RLS is the backstop
// independent of the edge guard. The minted token is exactly the value the gateway
// would have placed on the backend's Authorization header (aud-bound, EdDSA), so the
// receiving ServiceAuthMiddleware accepts it and the only thing that can deny the
// cross-tenant access is the tenant-scoped RLS row load.
func mintServiceToken(t *testing.T, signer *jwt.ServiceSigner, aud, subject, tenantID string, roles []string) string {
	t.Helper()
	tok, err := signer.MintService(aud, subject, tenantID, roles)
	require.NoError(t, err)
	return tok
}
