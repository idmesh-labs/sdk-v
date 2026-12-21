# sdk-v documentation

The V SDK for host systems integrating with an idmesh authority.

## Start here

- [README](../README.md) - install, quick start, full API table
- [`idmesh/idmesh.v`](../idmesh/idmesh.v) - module docs and version
- [`idmesh/client.v`](../idmesh/client.v) - `Client`, `HttpTransport`,
  discovery, PKCE login, token calls, userinfo, `verify_token`
- [`idmesh/jwt.v`](../idmesh/jwt.v) - decode, EdDSA verification, claim checks
- [`idmesh/jwks.v`](../idmesh/jwks.v) - JWK/JWKS parsing and key selection
- [`idmesh/pkce.v`](../idmesh/pkce.v) - RFC 7636 verifier and S256 challenge
- [`idmesh/federation.v`](../idmesh/federation.v) - authenticated peer reads
- [`idmesh/testing/mock.v`](../idmesh/testing/mock.v) - `MockTransport`
- [`examples/basic`](../examples/basic) - minimal usage

## Tests

`v test .` - PKCE (RFC vector), JWT accept/reject cases, JWKS selection, client
calls with a mock transport, federation, and the shared conformance corpus in
[`tests/vectors`](../tests/vectors).

## Install

Place the module at `~/.vmodules/idmesh` (or vendor the `idmesh/` folder) so
`import idmesh` resolves. See the README for details.

## Family

[spec](https://github.com/idmesh-labs/spec) ·
[authority](https://github.com/idmesh-labs/authority) ·
Docs: [idmesh](https://github.com/idmesh-labs/idmesh).
