module idmesh

import crypto.rand
import crypto.sha256
import encoding.base64

// Pkce is a proof key pair for the authorization code flow (RFC 7636).
// The verifier stays in the caller's session; only the challenge is sent.
pub struct Pkce {
pub:
	verifier  string
	challenge string
}

// new_pkce generates a random 256-bit verifier and its S256 challenge.
pub fn new_pkce() !Pkce {
	raw := rand.bytes(32)!
	verifier := base64.url_encode(raw)
	return Pkce{
		verifier:  verifier
		challenge: challenge_for(verifier)
	}
}

// challenge_for computes the S256 challenge of a verifier:
// BASE64URL(SHA256(ASCII(verifier))) without padding.
pub fn challenge_for(verifier string) string {
	return base64.url_encode(sha256.sum(verifier.bytes()))
}
