module main

import idmesh
import idmesh.testing

const peer = 'http://peer.local'

fn mock_federation(transport idmesh.HttpTransport) idmesh.FederationClient {
	return idmesh.new_federation_client_with_transport(idmesh.FederationConfig{
		authority_url: peer
		node_id:       'idm:s2.corp'
		peer_token:    'peer-token'
	}, transport)
}

fn test_pull_events_maps_type_field() ! {
	query := idmesh.encode_query(map[string]string{
		'since': '0'
		'limit': '2'
	})
	transport := testing.MockTransport{
		responses: {
			'GET ${peer}/federation/v1/events?${query}': idmesh.HttpResponse{
				status: 200
				body:   '{"events":[{"seq":1,"prev":"","type":"account.link","issuer":"idm:s1.corp","iat":"2026-01-01T00:00:00Z","payload":{"a":"alice@s1.corp"},"sig":"sig-1"}],"next":2,"has_more":false}'
			}
		}
	}
	page := mock_federation(transport).pull_events(0, 2)!
	assert page.events.len == 1
	assert page.events[0].seq == 1
	assert page.events[0].event_type == 'account.link'
	assert page.events[0].issuer == 'idm:s1.corp'
	assert page.next == 2
	assert !page.has_more
}

fn test_pull_events_error() {
	transport := testing.MockTransport{
		responses: {
			'GET ${peer}/federation/v1/events?limit=10&since=0': idmesh.HttpResponse{
				status: 401
				body:   '{"error":"unauthorized"}'
			}
		}
	}
	_ := mock_federation(transport).pull_events(0, 10) or {
		assert err.msg().contains('unauthorized')
		return
	}
	assert false, 'expected an unauthorized error'
}

fn test_list_links() ! {
	query := idmesh.encode_query(map[string]string{
		'fqid': 'alice@s1.corp'
	})
	transport := testing.MockTransport{
		responses: {
			'GET ${peer}/federation/v1/links?${query}': idmesh.HttpResponse{
				status: 200
				body:   '[{"a":"alice@s1.corp","b":"alice@s2.corp","iat":"2026-01-01T00:00:00Z","sig_a":"x","sig_b":"y","status":"active"}]'
			}
		}
	}
	links := mock_federation(transport).list_links('alice@s1.corp')!
	assert links.len == 1
	assert links[0].b == 'alice@s2.corp'
	assert links[0].status == 'active'
}

fn test_fetch_keys() ! {
	transport := testing.MockTransport{
		responses: {
			'GET ${peer}/federation/v1/keys': idmesh.HttpResponse{
				status: 200
				body:   '{"node_id":"idm:s1.corp","signing":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"AAAA"}],"encryption":[]}'
			}
		}
	}
	keys := mock_federation(transport).fetch_keys()!
	assert keys.node_id == 'idm:s1.corp'
	assert keys.signing.len == 1
	assert keys.signing[0].kid == 'k1'
	assert keys.encryption.len == 0
}

fn test_pull_revocations_returns_raw_bundle() ! {
	transport := testing.MockTransport{
		responses: {
			'GET ${peer}/federation/v1/revocations': idmesh.HttpResponse{
				status: 200
				body:   '{"issued_at":"2026-01-01T00:00:00Z","entries":[],"sig":"x"}'
			}
		}
	}
	bundle := mock_federation(transport).pull_revocations()!
	assert bundle.contains('issued_at')
}
