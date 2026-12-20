module idmesh

import crypto.ed25519
import encoding.base64
import json2

// Jwk is one JSON Web Key. idmesh uses OKP/Ed25519 for signing.
pub struct Jwk {
pub:
	kty string
	crv string
	x   string
	kid string
	alg string
	use string
}

// Jwks is a JSON Web Key Set as served at /oauth/jwks.json.
pub struct Jwks {
pub:
	keys []Jwk
}

// parse_jwks decodes a JWKS document.
pub fn parse_jwks(body string) !Jwks {
	return json2.decode[Jwks](body, json2.DecoderOptions{})
}

// signing_key selects the Ed25519 verification key for a key id.
// An empty kid selects the first Ed25519 signing key.
pub fn (j Jwks) signing_key(kid string) !ed25519.PublicKey {
	for k in j.keys {
		if k.kty != 'OKP' || k.crv != 'Ed25519' {
			continue
		}
		if k.use != '' && k.use != 'sig' {
			continue
		}
		if kid != '' && k.kid != kid {
			continue
		}
		raw := base64.url_decode(k.x)
		if raw.len != 32 {
			return error('idmesh: invalid Ed25519 key length ${raw.len}')
		}
		return ed25519.PublicKey(raw)
	}
	if kid != '' {
		return error('idmesh: no signing key for kid "${kid}"')
	}
	return error('idmesh: no Ed25519 signing key in JWKS')
}
