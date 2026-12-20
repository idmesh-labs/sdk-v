module idmesh

fn test_challenge_rfc7636_vector() {
	// RFC 7636, Appendix B.
	verifier := 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'
	assert challenge_for(verifier) == 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'
}

fn test_new_pkce() ! {
	a := new_pkce()!
	b := new_pkce()!
	// 32 random bytes -> 43 base64url characters.
	assert a.verifier.len == 43
	assert a.challenge == challenge_for(a.verifier)
	assert a.verifier != b.verifier
	assert a.challenge != b.challenge
}
