# idmesh-sdk-v

The V SDK for integrating a system with an idmesh authority: login, token
verification, federation helpers and a test transport.

## Layout

```
idmesh/                 the importable module (`import idmesh`)
  idmesh.v              module documentation and version
  config.v              Config and validation
  client.v              Client, HttpTransport, OAuth calls
  pkce.v                PKCE (RFC 7636) verifier and S256 challenge
  jwt.v                 JWT decode, EdDSA verification, claim validation
  jwks.v                JWK/JWKS parsing and key selection
  federation.v          peer-authenticated federation client
  errors.v              ApiError
  testing/mock.v        MockTransport for tests (import idmesh.testing)
tests/                  integration tests of the module
examples/basic/         minimal usage
v.mod
```

## Install

From this repository root, local imports resolve automatically:

```sh
v run examples/basic/main.v
```

To make `import idmesh` work system-wide, place the module where V looks for it:

```sh
git clone <this-repo> ~/.vmodules/idmesh
# Windows: git clone <this-repo> %USERPROFILE%\.vmodules\idmesh
```

Host projects can also vendor the `idmesh/` folder directly.

## Quick start

```v
import idmesh

fn main() {
	client := idmesh.new_client(idmesh.Config{
		authority_url: 'http://10.20.30.40:8080'
		client_id:     'shop'
		redirect_uri:  'http://shop.corp/callback'
	})

	// 1. Redirect the browser and keep state + verifier in the session.
	login := client.begin_login()!
	println(login.url)
	println(login.state)
	println(login.verifier)

	// 2. On the callback:
	tokens := client.exchange_code(code, verifier)!

	// 3. Verify the token against the authority JWKS.
	claims := client.verify_token(tokens.access_token, idmesh.VerifyOptions{
		audience: 'shop'
	})!
	println(claims.sub)
}
```

## API

### Config

| Field | Default | Meaning |
| --- | --- | --- |
| `authority_url` | required | Base URL, e.g. `http://10.20.30.40:8080` |
| `client_id` | required | Registered relying system |
| `client_secret` | `''` | Optional for confidential clients |
| `redirect_uri` | required | Exact registered callback |
| `scopes` | `['openid', 'profile']` | Requested scopes |
| `timeout_secs` | `15` | HTTP timeout |
| `clock_skew_secs` | `300` | Claim validation skew |

### Client

| Method | Description |
| --- | --- |
| `new_client(config)` | Default `net.http` transport |
| `new_client_with_transport(config, transport)` | Custom transport (tests) |
| `discovery_url()` | Node metadata endpoint |
| `discovery()` | Fetch and decode node metadata |
| `begin_login()` | PKCE authorization request (URL, state, verifier) |
| `exchange_code(code, verifier)` | Redeem the code |
| `refresh(refresh_token)` | Rotate a token set |
| `revoke(token)` | RFC 7009 revocation |
| `userinfo(access_token)` | UserInfo claims including `additional`, `avatar`, `name_from_additional()` |
| `fetch_jwks()` | Download public keys |
| `verify_token(token, opts)` | Verify signature and claims (issuer auto-detected) |

### Token verification

`decode_jwt` parses without verifying. `verify_jwt` requires an EdDSA header,
checks the signature against the JWKS key selected by `kid`, then validates:

- `iss` equals the expected issuer,
- `aud` equals the expected audience (single string in idmesh tokens),
- `exp` present (by default) and not expired beyond the clock skew,
- `nbf` and `iat` within the skew,
- `nonce` when requested.

`alg: none`, HS256 and unknown `kid` are rejected.

### Federation

```v
fed := idmesh.new_federation_client(idmesh.FederationConfig{
	authority_url: 'http://10.20.30.41:8080'
	node_id:       'idm:s2.corp'
	peer_token:    'idmp_...'
})
page := fed.pull_events(0, 100)!
links := fed.list_links('alice@s1.corp')!
keys := fed.fetch_keys()!
bundle := fed.pull_revocations()!
```

Push signing lives in the authority, which owns the node key; the SDK provides
the authenticated pull side and JSON types for events, links and keys.

### Errors

Non-2xx responses return `idmesh.ApiError` carrying the HTTP status, the OAuth
error code and its description. Any other failure returns a descriptive error
string.

## Testing

The module uses `idmesh.testing.MockTransport`, so tests never touch the
network:

```v
import idmesh
import idmesh.testing

transport := testing.MockTransport{
	responses: {
		'GET http://auth.local/oauth/jwks.json': idmesh.HttpResponse{
			status: 200
			body:   '{"keys":[]}'
		}
	}
}
client := idmesh.new_client_with_transport(config, transport)
```

Run all tests:

```sh
v test .
```

## Security notes

- Keep `state` and the PKCE `verifier` server-side per login attempt.
- Always verify tokens (never `decode_jwt` alone) before trusting claims.
- Compare `aud` with your own client id, and check `acr`/`amr` for MFA policy.
- Use TLS or a trusted VPN between the host system and the authority; signed
  federation messages remain verifiable either way.

## Documentation

- [SDK integration](../docs/sdk-integration.md)
- [Protocol](../docs/protocol.md)
- OpenAPI contract: [idmesh-spec](../idmesh-spec/openapi)
