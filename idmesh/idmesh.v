// idmesh is the V SDK for integrating a system with an idmesh authority.
//
// It provides:
// - configuration and endpoint discovery
// - PKCE login helpers and OAuth token calls
// - JWT verification against an authority JWKS
// - federation helpers (event pull/push, account links)
//
// All HTTP traffic goes through the HttpTransport interface, so tests run
// without a network.
module idmesh

pub const version = '0.1.0'
