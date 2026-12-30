# API reference

Module `idmesh` (`idmesh/`). All functions and types below are public.

## Configuration and client

```v
pub struct Config {
pub:
	authority_url   string
	client_id       string
	client_secret   string
	redirect_uri    string
	scopes          []string = ['openid', 'profile']
	timeout_secs    int      = 15
	clock_skew_secs int      = 300
}
```

| Function | Returns |
| --- | --- |
| `Config.timeout() time.Duration` | HTTP timeout |
| `Config.validate() !` | Field validation |
| `new_client(Config) Client` | Client with the network transport |
| `new_client_with_transport(Config, HttpTransport) Client` | Custom transport (tests) |
| `Client.endpoint(path) string` | Base URL + path |
| `Client.discovery_url() string` | `/.well-known/identity-node.json` |
| `Client.discovery() !NodeMetadata` | Fetch metadata |
| `Client.begin_login() !LoginRequest` | `{url, state, verifier, challenge}` |
| `Client.exchange_code(code, verifier) !TokenSet` | Redeem a code |
| `Client.refresh(refresh_token) !TokenSet` | Rotate tokens |
| `Client.revoke(token) !` | RFC 7009 |
| `Client.userinfo(access_token) !UserInfo` | Claims |
| `Client.fetch_jwks() !Jwks` | Public keys |
| `Client.verify_token(token, VerifyOptions) !TokenClaims` | Signature + claims (issuer auto-detected) |

Types: `NodeMetadata`, `TokenSet`, `UserInfo`, `LoginRequest`.

`UserInfo` includes `avatar string` and `additional map[string]json2.Any`, plus
`name_from_additional()` and `avatar_from_additional()` methods. Authorities
store `name` and `avatar` inside `additional`, a user-editable JSON object.

## Transport

```v
pub interface HttpTransport {
	get(url string, headers map[string]string) !HttpResponse
	post(url string, headers map[string]string, body string) !HttpResponse
}
```

`HttpResponse{status, body}` · `NetHttpTransport{timeout_secs}` ·
`idmesh.testing.MockTransport{responses map[string]HttpResponse}` (keys are
`"METHOD url"`) · `encode_query(map[string]string) string`.

## PKCE and JWT

| Function | Returns |
| --- | --- |
| `new_pkce() !Pkce` | Random verifier + S256 challenge |
| `challenge_for(verifier) string` | BASE64URL(SHA256(verifier)) |
| `decode_jwt(token) !DecodedJwt` | Parse without verifying |
| `verify_jwt(token, Jwks, VerifyOptions) !TokenClaims` | Verify signature and claims |
| `validate_claims(TokenClaims, VerifyOptions) !` | iss/aud/exp/nbf/iat/nonce |
| `authorization_bearer(header) ?string` | Extract a bearer token |

`VerifyOptions{issuer, audience, now, clock_skew_secs, require_exp, nonce}` ·
`TokenClaims{iss, sub, aud, exp, iat, nbf, jti, nonce, acr, amr, link, avatar, additional}`
and `name_from_additional()`.
`alg: none`, HS256 and unknown `kid` are rejected.

## JWKS

```v
parse_jwks(body string) !Jwks
(Jwks) signing_key(kid string) !ed25519.PublicKey
```

`Jwk{kty, crv, x, kid, alg, use}`.

## Federation

```v
new_federation_client(FederationConfig) FederationClient
new_federation_client_with_transport(FederationConfig, HttpTransport) FederationClient
```

| Method | Returns |
| --- | --- |
| `pull_events(since, limit)` | `EventPage{events, next, has_more}` |
| `pull_revocations()` | Raw signed bundle |
| `fetch_keys()` | `NodeKeys{node_id, signing, encryption}` |
| `list_links(fqid)` | `[]Link` |

`FederationConfig{authority_url, node_id, peer_token, timeout_secs}` ·
`Event{seq, prev, event_type, issuer, iat, payload, sig}`.

## Errors

Non-2xx answers become `ApiError{status, error_code, description}` (implements
`IError` with `msg()` and `code()`).
