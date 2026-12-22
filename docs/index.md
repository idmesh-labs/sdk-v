# sdk-v documentation

The V SDK for host systems integrating with an idmesh authority.

- [API reference](api.md) - every public type and function
- [Repository README](https://github.com/idmesh-labs/sdk-v/blob/main/README.md) -
  install, quick start, API table
- [`idmesh/idmesh.v`](https://github.com/idmesh-labs/sdk-v/blob/main/idmesh/idmesh.v) -
  module docs and version
- [`idmesh/client.v`](https://github.com/idmesh-labs/sdk-v/blob/main/idmesh/client.v) -
  `Client`, `HttpTransport`, discovery, PKCE login, token calls, userinfo
- [`idmesh/jwt.v`](https://github.com/idmesh-labs/sdk-v/blob/main/idmesh/jwt.v) -
  decode, EdDSA verification, claim checks
- [`idmesh/jwks.v`](https://github.com/idmesh-labs/sdk-v/blob/main/idmesh/jwks.v) -
  JWK/JWKS parsing and key selection
- [`idmesh/pkce.v`](https://github.com/idmesh-labs/sdk-v/blob/main/idmesh/pkce.v) -
  RFC 7636 verifier and S256 challenge
- [`idmesh/federation.v`](https://github.com/idmesh-labs/sdk-v/blob/main/idmesh/federation.v) -
  authenticated peer reads
- [`idmesh/testing/mock.v`](https://github.com/idmesh-labs/sdk-v/blob/main/idmesh/testing/mock.v) -
  `MockTransport`
- [`examples/basic`](https://github.com/idmesh-labs/sdk-v/tree/main/examples/basic)

## Tests

`v test .` - PKCE (RFC vector), JWT accept/reject cases, JWKS selection, client
calls with a mock transport, federation, and the shared conformance corpus in
[`tests/vectors`](https://github.com/idmesh-labs/sdk-v/tree/main/tests/vectors).

## Install

Place the module at `~/.vmodules/idmesh` (or vendor the `idmesh/` folder) so
`import idmesh` resolves. See the README for details.

## Family

[spec](https://idmesh-labs.github.io/spec/) ·
[authority](https://idmesh-labs.github.io/authority/) ·
Docs: [idmesh](https://idmesh-labs.github.io/idmesh/).
