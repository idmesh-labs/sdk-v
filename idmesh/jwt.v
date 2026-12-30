module idmesh

import crypto.ed25519
import encoding.base64
import json2
import time

// eddsa is the only JWT algorithm accepted by idmesh.
pub const eddsa = 'EdDSA'

// JwtHeader is the decoded JOSE header.
pub struct JwtHeader {
pub:
	alg string
	typ string
	kid string
}

// TokenClaims are the claims idmesh authorities issue.
//
// `aud` is a single string in idmesh tokens; a token with an array audience
// is not an idmesh token and is rejected.
pub struct TokenClaims {
pub:
	iss   string
	sub   string
	aud   string
	exp   i64
	iat   i64
	nbf   i64
	jti   string
	nonce string
	acr   string
	amr   []string
	link  []string
pub mut:
	avatar     string
	additional map[string]json2.Any
}

// name_from_additional returns the display name from a token's additional
// claims, or '' when absent.
pub fn (c TokenClaims) name_from_additional() string {
	val := c.additional['name'] or { json2.Any('') }
	return val.str()
}

// DecodedJwt is a parsed but not yet verified token.
pub struct DecodedJwt {
pub:
	header        JwtHeader
	claims        TokenClaims
	signing_input string
	signature     []u8
}

// VerifyOptions controls signature and claim validation.
pub struct VerifyOptions {
pub:
	issuer          string
	audience        string
	now             i64  = -1
	clock_skew_secs int  = 300
	require_exp     bool = true
	nonce           string
}

// decode_jwt splits and decodes a compact JWS without verifying it.
// Never trust its output before verify_jwt succeeds.
pub fn decode_jwt(token string) !DecodedJwt {
	parts := token.split('.')
	if parts.len != 3 {
		return error('idmesh: malformed JWT')
	}
	if parts[0] == '' || parts[1] == '' || parts[2] == '' {
		return error('idmesh: malformed JWT')
	}
	header := json2.decode[JwtHeader](base64.url_decode_str(parts[0]), json2.DecoderOptions{})!
	mut claims := json2.decode[TokenClaims](base64.url_decode_str(parts[1]), json2.DecoderOptions{})!
	all := json2.decode[map[string]json2.Any](base64.url_decode_str(parts[1]), json2.DecoderOptions{}) or { map[string]json2.Any{} }
	avatar_val := all['avatar'] or { json2.Any('') }
	claims.avatar = avatar_val.str()
	additional_val := all['additional'] or { json2.Any('') }
	if additional_val.str() != '' {
		claims.additional = json2.decode[map[string]json2.Any](additional_val.str(), json2.DecoderOptions{}) or {
			map[string]json2.Any{}
		}
	}
	return DecodedJwt{
		header:        header
		claims:        claims
		signing_input: '${parts[0]}.${parts[1]}'
		signature:     base64.url_decode(parts[2])
	}
}

// verify_jwt verifies the EdDSA signature against the authority JWKS and
// validates the standard claims.
pub fn verify_jwt(token string, jwks Jwks, opts VerifyOptions) !TokenClaims {
	decoded := decode_jwt(token)!
	if decoded.header.alg != eddsa {
		return error('idmesh: unsupported JWT algorithm "${decoded.header.alg}"')
	}
	key := jwks.signing_key(decoded.header.kid)!
	valid := ed25519.verify(key, decoded.signing_input.bytes(), decoded.signature)!
	if !valid {
		return error('idmesh: invalid JWT signature')
	}
	validate_claims(decoded.claims, opts)!
	return decoded.claims
}

// validate_claims checks issuer, audience, expiry, not-before, issued-at and
// nonce. A clock skew of VerifyOptions.clock_skew_secs is tolerated.
pub fn validate_claims(claims TokenClaims, opts VerifyOptions) ! {
	now := if opts.now >= 0 { opts.now } else { time.unix_now() }
	skew := i64(opts.clock_skew_secs)
	if opts.issuer != '' && claims.iss != opts.issuer {
		return error('idmesh: invalid issuer "${claims.iss}"')
	}
	if opts.audience != '' && claims.aud != opts.audience {
		return error('idmesh: invalid audience "${claims.aud}"')
	}
	if opts.require_exp && claims.exp == 0 {
		return error('idmesh: missing exp claim')
	}
	if claims.exp != 0 && now > claims.exp + skew {
		return error('idmesh: token expired')
	}
	if claims.nbf != 0 && now + skew < claims.nbf {
		return error('idmesh: token not yet valid')
	}
	if claims.iat != 0 && claims.iat > now + skew {
		return error('idmesh: token issued in the future')
	}
	if opts.nonce != '' && claims.nonce != opts.nonce {
		return error('idmesh: invalid nonce')
	}
}
