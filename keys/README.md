# Signing Keys — DEV ONLY

> **WARNING: DEV-ONLY KEYS. DO NOT USE IN PRODUCTION.**
>
> The Ed25519 keypair in this directory (`ed25519_dev.pem`, `ed25519_dev.pub.pem`)
> is **committed to the repository on purpose** for local development and tests.
> It is intentionally a **non-secret, public, throwaway** keypair.

## Why these keys are committed

- The `alg=none` rejection guarantee test (AUTH-04) and JWKS round-trip tests
  need a **stable, deterministic** signing key that survives process restarts
  and is identical across `docker-compose`, `make test`, and CI.
- A committed dev keypair removes "works on my machine" key drift and lets any
  reviewer run `docker-compose up` with zero key setup.

## Files

| File                          | Contents                                                  |
|-------------------------------|-----------------------------------------------------------|
| `ed25519_dev.pem`             | PKCS#8 Ed25519 **private** key — signs **user** tokens (dev-only)     |
| `ed25519_dev.pub.pem`         | PKIX Ed25519 **public** key — verifies user tokens (dev-only)        |
| `ed25519_service_dev.pem`     | PKCS#8 Ed25519 **private** key — signs **service (S2S)** tokens only (dev-only) |
| `ed25519_service_dev.pub.pem` | PKIX Ed25519 **public** key — verifies service tokens (dev-only)     |

There are **two distinct keypairs** with **two distinct key ids** (D-07): one for
user tokens, one for the gateway's audience-bound service (S2S) tokens. The two
trust domains are separated on purpose — a leaked service key cannot mint user
tokens and vice-versa. The gateway publishes **both** public keys (distinct kids)
in its `/.well-known/jwks.json`.

The key ids (`kid`) are supplied via env (see `.env.example`):

| Key                       | env                       | dev value            |
|---------------------------|---------------------------|----------------------|
| user signing key          | `APP_SIGNING_KID`         | `dev-ed25519-1`      |
| service (S2S) signing key | `APP_SERVICE_SIGNING_KID` | `dev-ed25519-svc-1`  |

The service key is supplied to the gateway via `APP_SERVICE_SIGNING_KEY_PATH`
(dev/compose) or `APP_SERVICE_SIGNING_KEY_PEM` (production secret injection),
mirroring the user-key fields.

## Production path (NOT these keys)

In production the signing key is **never** committed. It is supplied at runtime
via one of:

- `APP_SIGNING_KEY_PEM` — the PEM bytes injected from a secret store, or
- `APP_SIGNING_KEY_PATH` — a path to a secret mounted by the orchestrator.

The production key material is issued, stored, and rotated by a managed KMS /
secrets manager — **AWS KMS, GCP KMS, or HashiCorp Vault** — with the private
key never leaving the HSM/KMS boundary in plaintext. Rotation publishes a new
`kid` into `/.well-known/jwks.json` (a key set / array) so in-flight tokens
signed with the previous key continue to validate during the overlap window.
