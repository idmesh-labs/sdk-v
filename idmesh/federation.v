module idmesh

import json2

// FederationConfig authenticates a host system against a peer authority.
// The peer token is issued by the peer's admin (see idmeshctl peer invite).
pub struct FederationConfig {
pub:
	authority_url string
	node_id       string
	peer_token    string
	timeout_secs  int = 15
}

// Event is one signed entry of an authority's hash-chained log.
pub struct Event {
pub:
	seq        i64
	prev       string
	event_type string @[json: 'type']
	issuer     string
	iat        string
	payload    json2.Any
	sig        string
}

// EventPage is one page of pulled events.
pub struct EventPage {
pub:
	events   []Event
	next     i64
	has_more bool
}

// Link is a mutually signed account association.
pub struct Link {
pub:
	a      string
	b      string
	iat    string
	sig_a  string
	sig_b  string
	status string
}

// NodeKeys is the key set a peer publishes.
pub struct NodeKeys {
pub:
	node_id    string
	signing    []Jwk
	encryption []Jwk
}

// FederationClient talks to peer authorities with a peer token.
pub struct FederationClient {
pub:
	config    FederationConfig
	transport HttpTransport
}

// new_federation_client builds a federation client with the network transport.
pub fn new_federation_client(config FederationConfig) FederationClient {
	return FederationClient{
		config:    config
		transport: NetHttpTransport{
			timeout_secs: config.timeout_secs
		}
	}
}

// new_federation_client_with_transport builds a federation client with a
// custom transport (tests, or a host-specific HTTP stack).
pub fn new_federation_client_with_transport(config FederationConfig, transport HttpTransport) FederationClient {
	return FederationClient{
		config:    config
		transport: transport
	}
}

fn (f &FederationClient) endpoint(path string) string {
	return '${f.config.authority_url.trim_right('/')}${path}'
}

fn (f &FederationClient) auth_headers() map[string]string {
	return {
		'Authorization': 'Bearer ${f.config.peer_token}'
		'Accept':        'application/json'
		'X-IdMesh-Node': f.config.node_id
	}
}

// pull_events fetches one page of the peer's event log.
pub fn (f &FederationClient) pull_events(since i64, limit int) !EventPage {
	query := encode_query(map[string]string{
		'since': since.str()
		'limit': limit.str()
	})
	resp := f.transport.get('${f.endpoint('/federation/v1/events')}?${query}', f.auth_headers())!
	body := check_response(resp)!
	return json2.decode[EventPage](body, json2.DecoderOptions{})
}

// pull_revocations fetches the signed revocation bundle.
pub fn (f &FederationClient) pull_revocations() !string {
	resp := f.transport.get(f.endpoint('/federation/v1/revocations'), f.auth_headers())!
	return check_response(resp)
}

// fetch_keys fetches the peer's current signing and encryption keys.
pub fn (f &FederationClient) fetch_keys() !NodeKeys {
	resp := f.transport.get(f.endpoint('/federation/v1/keys'), f.auth_headers())!
	body := check_response(resp)!
	return json2.decode[NodeKeys](body, json2.DecoderOptions{})
}

// list_links returns the account links involving an FQID.
pub fn (f &FederationClient) list_links(fqid string) ![]Link {
	query := encode_query(map[string]string{
		'fqid': fqid
	})
	resp := f.transport.get('${f.endpoint('/federation/v1/links')}?${query}', f.auth_headers())!
	body := check_response(resp)!
	return json2.decode[[]Link](body, json2.DecoderOptions{})
}
