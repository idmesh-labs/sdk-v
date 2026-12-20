module idmesh

import json2
import os

struct ConformanceVector {
	name   string
	token  string
	expect ConformanceExpect
}

struct ConformanceExpect {
	valid bool
	error string
}

struct ConformanceCorpus {
	issuer   string
	audience string
	now      i64
	jwks     Jwks
	vectors  []ConformanceVector
}

fn verify_error(token string, jwks Jwks, opts VerifyOptions) string {
	_ := verify_jwt(token, jwks, opts) or { return err.msg() }
	return ''
}

fn test_conformance_vectors() ! {
	path := os.join_path(os.dir(@FILE), '..', 'tests', 'vectors', 'token-validation.json')
	corpus := json2.decode[ConformanceCorpus](os.read_file(path)!, json2.DecoderOptions{})!
	assert corpus.vectors.len > 0
	for vector in corpus.vectors {
		opts := VerifyOptions{
			issuer:   corpus.issuer
			audience: corpus.audience
			now:      corpus.now
		}
		if vector.expect.valid {
			claims := verify_jwt(vector.token, corpus.jwks, opts)!
			assert claims.iss == corpus.issuer
		} else {
			message := verify_error(vector.token, corpus.jwks, opts)
			assert message.contains(vector.expect.error), '${vector.name}: "${message}" does not contain "${vector.expect.error}"'
		}
	}
}
