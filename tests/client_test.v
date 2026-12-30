module main

import crypto.ed25519
import encoding.base64
import idmesh
import idmesh.testing
import json2

const auth = 'http://auth.local'

fn mock_client(transport idmesh.HttpTransport) idmesh.Client {
	return idmesh.new_client_with_transport(idmesh.Config{
		authority_url: auth
		client_id:     'shop'
		redirect_uri:  'http://shop/cb'
	}, transport)
}

fn signed_token(private_key ed25519.PrivateKey, kid string, claims string) !string {
	header := base64.url_encode_str('{"alg":"EdDSA","typ":"JWT","kid":"${kid}"}')
	payload := base64.url_encode_str(claims)
	input := '${header}.${payload}'
	signature := private_key.sign(input.bytes())!
	return '${input}.${base64.url_encode(signature)}'
}

fn test_begin_login_builds_pkce_url() ! {
	client := idmesh.new_client(idmesh.Config{
		authority_url: auth
		client_id:     'shop'
		redirect_uri:  'http://shop/cb'
	})
	req := client.begin_login()!
	assert req.url.starts_with('${auth}/oauth/authorize?')
	assert req.url.contains('code_challenge_method=S256')
	assert req.url.contains('code_challenge=${req.challenge}')
	assert req.url.contains('state=${req.state}')
	assert req.verifier.len == 43
}

fn test_discovery() ! {
	transport := testing.MockTransport{
		responses: {
			'GET ${auth}/.well-known/identity-node.json': idmesh.HttpResponse{
				status: 200
				body:   '{"node_id":"idm:s1.corp","display_name":"S1","keys":[],"endpoints":{"token":"${auth}/oauth/token"}}'
			}
		}
	}
	meta := mock_client(transport).discovery()!
	assert meta.node_id == 'idm:s1.corp'
	assert meta.endpoints['token'] == '${auth}/oauth/token'
}

fn test_exchange_code() ! {
	transport := testing.MockTransport{
		responses: {
			'POST ${auth}/oauth/token': idmesh.HttpResponse{
				status: 200
				body:   '{"access_token":"at-1","token_type":"Bearer","expires_in":600,"refresh_token":"rt-1"}'
			}
		}
	}
	tokens := mock_client(transport).exchange_code('code-1', 'verifier-1')!
	assert tokens.access_token == 'at-1'
	assert tokens.token_type == 'Bearer'
	assert tokens.expires_in == 600
	assert tokens.refresh_token == 'rt-1'
}

fn test_token_error_surfaces_oauth_details() {
	transport := testing.MockTransport{
		responses: {
			'POST ${auth}/oauth/token': idmesh.HttpResponse{
				status: 400
				body:   '{"error":"invalid_grant","error_description":"code expired"}'
			}
		}
	}
	_ := mock_client(transport).exchange_code('code-1', 'verifier-1') or {
		assert err.msg().contains('invalid_grant')
		assert err.msg().contains('code expired')
		return
	}
	assert false, 'expected an error'
}

fn test_userinfo() ! {
	transport := testing.MockTransport{
		responses: {
			'GET ${auth}/userinfo': idmesh.HttpResponse{
				status: 200
				body:   '{"sub":"alice@s1.corp","email":"alice@corp.local","email_verified":true}'
			}
		}
	}
	info := mock_client(transport).userinfo('at-1')!
	assert info.sub == 'alice@s1.corp'
	assert info.email_verified
}

fn test_userinfo_additional() ! {
	transport := testing.MockTransport{
		responses: {
			'GET ${auth}/userinfo': idmesh.HttpResponse{
				status: 200
				body:   '{"sub":"alice@s1.corp","email":"alice@corp.local","email_verified":true,"avatar":"https://img.local/a.png","additional":{"name":"Alice Smith","avatar":"https://img.local/a.png","department":"sales"}}'
			}
		}
	}
	info := mock_client(transport).userinfo('at-1')!
	assert info.name_from_additional() == 'Alice Smith'
	assert info.avatar_from_additional() == 'https://img.local/a.png'
	dept := info.additional['department'] or { json2.Any('') }
	assert dept.str() == 'sales'
}

fn test_revoke() ! {
	transport := testing.MockTransport{
		responses: {
			'POST ${auth}/oauth/revoke': idmesh.HttpResponse{
				status: 200
				body:   ''
			}
		}
	}
	mock_client(transport).revoke('rt-1')!
}

fn test_verify_token_end_to_end() ! {
	public_key, private_key := ed25519.generate_key()!
	x := base64.url_encode(public_key)
	transport := testing.MockTransport{
		responses: {
			'GET ${auth}/.well-known/identity-node.json': idmesh.HttpResponse{
				status: 200
				body:   '{"node_id":"idm:s1.corp","display_name":"S1","keys":[],"endpoints":{}}'
			}
			'GET ${auth}/oauth/jwks.json':                idmesh.HttpResponse{
				status: 200
				body:   '{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","use":"sig","x":"${x}"}]}'
			}
		}
	}
	token := signed_token(private_key, 'k1', '{"iss":"idm:s1.corp","aud":"shop","sub":"alice@s1.corp","exp":2000}')!
	claims := mock_client(transport).verify_token(token, idmesh.VerifyOptions{
		audience: 'shop'
		now:      1500
	})!
	assert claims.sub == 'alice@s1.corp'
	assert claims.iss == 'idm:s1.corp'
}

fn test_authorization_bearer() {
	first := idmesh.authorization_bearer('Bearer abc') or { '' }
	assert first == 'abc'
	second := idmesh.authorization_bearer('bearer  xyz ') or { '' }
	assert second == 'xyz'
	if _ := idmesh.authorization_bearer('Basic abc') {
		assert false, 'Basic must not yield a bearer token'
	}
	if _ := idmesh.authorization_bearer('') {
		assert false, 'an empty header must not yield a bearer token'
	}
}
