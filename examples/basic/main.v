module main

import idmesh

fn main() {
	client := idmesh.new_client(idmesh.Config{
		authority_url: 'http://10.20.30.40:8080'
		client_id:     'demo'
		redirect_uri:  'http://127.0.0.1:8080/callback'
	})
	println('discovery: ${client.discovery_url()}')
	login := client.begin_login() or {
		println('login error: ${err}')
		return
	}
	println('authorize: ${login.url}')
	println('verifier (keep in the session): ${login.verifier}')
}
