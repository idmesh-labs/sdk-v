module idmesh

import crypto.ed25519
import encoding.base64

struct TestKeys {
	jwks Jwks
	priv ed25519.PrivateKey
}

fn make_test_keys() !TestKeys {
	public_key, private_key := ed25519.generate_key()!
	return TestKeys{
		jwks: Jwks{
			keys: [
				Jwk{
					kty: 'OKP'
					crv: 'Ed25519'
					x:   base64.url_encode(public_key)
					kid: 'k1'
					alg: 'EdDSA'
					use: 'sig'
				},
			]
		}
		priv: private_key
	}
}

fn sign_token(private_key ed25519.PrivateKey, kid string, claims string) !string {
	header := base64.url_encode_str('{"alg":"EdDSA","typ":"JWT","kid":"${kid}"}')
	payload := base64.url_encode_str(claims)
	input := '${header}.${payload}'
	signature := private_key.sign(input.bytes())!
	return '${input}.${base64.url_encode(signature)}'
}

fn test_verify_valid_token() ! {
	keys := make_test_keys()!
	token := sign_token(keys.priv, 'k1', '{"iss":"idm:s1.corp","sub":"alice@s1.corp","aud":"s2.corp","exp":2000,"iat":1000,"amr":["pwd","otp"]}')!
	claims := verify_jwt(token, keys.jwks, VerifyOptions{
		issuer:   'idm:s1.corp'
		audience: 's2.corp'
		now:      1500
	})!
	assert claims.sub == 'alice@s1.corp'
	assert claims.aud == 's2.corp'
	assert claims.amr == ['pwd', 'otp']
}

fn test_reject_expired_token() ! {
	keys := make_test_keys()!
	token := sign_token(keys.priv, 'k1', '{"iss":"idm:s1.corp","aud":"s2.corp","exp":1000}')!
	_ := verify_jwt(token, keys.jwks, VerifyOptions{
		now:             2000
		clock_skew_secs: 0
	}) or {
		assert err.msg().contains('expired')
		return
	}
	assert false, 'expected the expired token to be rejected'
}

fn test_reject_wrong_audience() ! {
	keys := make_test_keys()!
	token := sign_token(keys.priv, 'k1', '{"iss":"idm:s1.corp","aud":"other","exp":2000}')!
	_ := verify_jwt(token, keys.jwks, VerifyOptions{
		audience: 's2.corp'
		now:      1500
	}) or {
		assert err.msg().contains('audience')
		return
	}
	assert false, 'expected the wrong audience to be rejected'
}

fn test_reject_wrong_issuer() ! {
	keys := make_test_keys()!
	token := sign_token(keys.priv, 'k1', '{"iss":"idm:evil","aud":"s2.corp","exp":2000}')!
	_ := verify_jwt(token, keys.jwks, VerifyOptions{
		issuer: 'idm:s1.corp'
		now:    1500
	}) or {
		assert err.msg().contains('issuer')
		return
	}
	assert false, 'expected the wrong issuer to be rejected'
}

fn test_reject_tampered_token() ! {
	keys := make_test_keys()!
	token := sign_token(keys.priv, 'k1', '{"iss":"idm:s1.corp","sub":"alice","exp":2000}')!
	// A valid JSON payload swapped in under the original signature.
	parts := token.split('.')
	other_payload := base64.url_encode_str('{"iss":"idm:s1.corp","sub":"mallory","exp":2000}')
	tampered := '${parts[0]}.${other_payload}.${parts[2]}'
	_ := verify_jwt(tampered, keys.jwks, VerifyOptions{ now: 1500 }) or {
		assert err.msg().contains('signature')
		return
	}
	assert false, 'expected the tampered token to be rejected'
}

fn test_reject_unknown_kid() ! {
	keys := make_test_keys()!
	token := sign_token(keys.priv, 'other-kid', '{"iss":"idm:s1.corp","exp":2000}')!
	_ := verify_jwt(token, keys.jwks, VerifyOptions{ now: 1500 }) or {
		assert err.msg().contains('no signing key')
		return
	}
	assert false, 'expected the unknown kid to be rejected'
}

fn test_reject_unsupported_alg() ! {
	header := base64.url_encode_str('{"alg":"HS256","typ":"JWT"}')
	payload := base64.url_encode_str('{"iss":"idm:s1.corp","exp":2000}')
	token := '${header}.${payload}.c2ln'
	_ := verify_jwt(token, Jwks{}, VerifyOptions{ now: 1500 }) or {
		assert err.msg().contains('unsupported')
		return
	}
	assert false, 'expected HS256 to be rejected'
}

fn test_validate_claims_not_before_and_nonce() {
	claims := TokenClaims{
		iss:   'idm:s1.corp'
		aud:   's2.corp'
		exp:   2000
		nbf:   1800
		nonce: 'n-1'
	}
	validate_claims(claims, VerifyOptions{
		now:             1500
		clock_skew_secs: 0
	}) or {
		assert err.msg().contains('not yet valid')
		return
	}
	assert false

	validate_claims(claims, VerifyOptions{
		now:   1900
		nonce: 'wrong'
	}) or {
		assert err.msg().contains('nonce')
		return
	}
	assert false

	validate_claims(claims, VerifyOptions{
		now:   1900
		nonce: 'n-1'
	})!
}
