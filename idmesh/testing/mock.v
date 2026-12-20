// MockTransport provides canned HTTP responses for SDK tests.
module testing

import idmesh

// MockTransport implements idmesh.HttpTransport without touching the network.
//
// Responses are keyed by "METHOD url", for example:
// "GET http://auth.local/.well-known/identity-node.json".
pub struct MockTransport {
pub:
	responses map[string]idmesh.HttpResponse
}

// get returns the canned GET response for the URL.
pub fn (m MockTransport) get(url string, headers map[string]string) !idmesh.HttpResponse {
	key := 'GET ${url}'
	return m.responses[key] or { error('mock: no response for ${key}') }
}

// post returns the canned POST response for the URL.
pub fn (m MockTransport) post(url string, headers map[string]string, body string) !idmesh.HttpResponse {
	key := 'POST ${url}'
	return m.responses[key] or { error('mock: no response for ${key}') }
}
