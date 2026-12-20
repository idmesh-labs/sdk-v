module idmesh

import encoding.base64

fn test_parse_jwks_and_select_key() ! {
	x := base64.url_encode([]u8{len: 32, init: 7})
	body := '{"keys":[{"kty":"RSA","kid":"rsa-1"},{"kty":"OKP","crv":"Ed25519","kid":"ed-1","use":"sig","x":"${x}"}]}'
	jwks := parse_jwks(body)!
	assert jwks.keys.len == 2
	key := jwks.signing_key('ed-1')!
	assert key.len == 32
}

fn test_select_first_signing_key() ! {
	x := base64.url_encode([]u8{len: 32, init: 3})
	jwks := parse_jwks('{"keys":[{"kty":"OKP","crv":"Ed25519","x":"${x}"}]}')!
	key := jwks.signing_key('')!
	assert key.len == 32
}

fn test_reject_missing_key() ! {
	jwks := parse_jwks('{"keys":[]}')!
	_ := jwks.signing_key('missing') or {
		assert err.msg().contains('no signing key')
		return
	}
	assert false, 'expected a missing key error'
}

fn test_reject_short_key() ! {
	jwks := parse_jwks('{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"bad","x":"AAAA"}]}')!
	_ := jwks.signing_key('bad') or {
		assert err.msg().contains('key length')
		return
	}
	assert false, 'expected an invalid key length error'
}
