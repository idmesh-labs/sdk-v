module idmesh

import crypto.rand
import encoding.base64
import json2
import net.http
import net.urllib
import time

// HttpResponse is the transport-neutral response used by the SDK.
pub struct HttpResponse {
pub:
	status int
	body   string
}

// HttpTransport is the HTTP seam. The default implementation uses net.http;
// tests inject a mock.
pub interface HttpTransport {
	get(url string, headers map[string]string) !HttpResponse
	post(url string, headers map[string]string, body string) !HttpResponse
}

// NetHttpTransport talks to the network with net.http.
pub struct NetHttpTransport {
pub:
	timeout_secs int = 15
}

// get performs a GET request.
pub fn (t NetHttpTransport) get(url string, headers map[string]string) !HttpResponse {
	header := http.new_custom_header_from_map(headers)!
	resp := http.fetch(http.FetchConfig{
		url:          url
		method:       .get
		header:       header
		read_timeout: t.timeout_secs * time.second
	})!
	return HttpResponse{ status: resp.status_code, body: resp.body }
}

// post performs a POST request with the given body.
pub fn (t NetHttpTransport) post(url string, headers map[string]string, body string) !HttpResponse {
	header := http.new_custom_header_from_map(headers)!
	resp := http.fetch(http.FetchConfig{
		url:          url
		method:       .post
		header:       header
		data:         body
		read_timeout: t.timeout_secs * time.second
	})!
	return HttpResponse{ status: resp.status_code, body: resp.body }
}

// NodeMetadata is the discovery document of an authority.
pub struct NodeMetadata {
pub:
	node_id               string
	display_name          string
	keys                  []Jwk
	endpoints             map[string]string
	max_staleness_seconds i64
}

// TokenSet is an OAuth token response.
pub struct TokenSet {
pub:
	access_token  string
	token_type    string
	expires_in    i64
	refresh_token string
	id_token      string
	scope         string
}

// UserInfo is the standard subset of /userinfo claims plus additional data.
pub struct UserInfo {
pub:
	sub                string
	email              string
	email_verified     bool
	preferred_username string
pub mut:
	name       string
	avatar     string
	additional map[string]json2.Any
}

// name_from_additional returns the display name from additional, falling back
// to the flat name field.
pub fn (u UserInfo) name_from_additional() string {
	val := u.additional['name'] or { json2.Any('') }
	if val.str() != '' {
		return val.str()
	}
	return u.name
}

// avatar_from_additional returns the avatar URL from additional, falling back
// to the flat avatar field.
pub fn (u UserInfo) avatar_from_additional() string {
	val := u.additional['avatar'] or { json2.Any('') }
	if val.str() != '' {
		return val.str()
	}
	return u.avatar
}

// LoginRequest is everything a caller must keep between redirect and
// callback: the URL to redirect to, and the PKCE verifier plus state.
pub struct LoginRequest {
pub:
	url       string
	state     string
	verifier  string
	challenge string
}

// Client talks to an idmesh authority on behalf of one relying system.
pub struct Client {
pub:
	config    Config
	transport HttpTransport
}

// new_client builds a client using the default network transport.
pub fn new_client(config Config) Client {
	return Client{
		config:    config
		transport: NetHttpTransport{
			timeout_secs: config.timeout_secs
		}
	}
}

// new_client_with_transport builds a client with a custom transport, used by
// tests and by host systems with their own HTTP stack.
pub fn new_client_with_transport(config Config, transport HttpTransport) Client {
	return Client{
		config:    config
		transport: transport
	}
}

// endpoint joins the authority base URL with an absolute path.
pub fn (c &Client) endpoint(path string) string {
	return '${c.config.authority_url.trim_right('/')}${path}'
}

// discovery_url returns the node metadata endpoint.
pub fn (c &Client) discovery_url() string {
	return c.endpoint('/.well-known/identity-node.json')
}

// discovery fetches the node metadata.
pub fn (c &Client) discovery() !NodeMetadata {
	resp := c.transport.get(c.discovery_url(), {
		'Accept': 'application/json'
	})!
	body := check_response(resp)!
	return json2.decode[NodeMetadata](body, json2.DecoderOptions{})
}

// begin_login starts an authorization code flow with PKCE.
// Keep LoginRequest.verifier and .state in the user session, then redirect
// the browser to LoginRequest.url.
pub fn (c &Client) begin_login() !LoginRequest {
	pkce := new_pkce()!
	state := base64.url_encode(rand.bytes(16)!)
	params := map[string]string{
		'response_type':         'code'
		'client_id':             c.config.client_id
		'redirect_uri':          c.config.redirect_uri
		'state':                 state
		'scope':                 c.config.scopes.join(' ')
		'code_challenge':        pkce.challenge
		'code_challenge_method': 'S256'
	}
	return LoginRequest{
		url:       '${c.endpoint('/oauth/authorize')}?${encode_query(params)}'
		state:     state
		verifier:  pkce.verifier
		challenge: pkce.challenge
	}
}

// exchange_code redeems an authorization code (with its PKCE verifier).
pub fn (c &Client) exchange_code(code string, verifier string) !TokenSet {
	return c.token_request(map[string]string{
		'grant_type':    'authorization_code'
		'code':          code
		'redirect_uri':  c.config.redirect_uri
		'client_id':     c.config.client_id
		'code_verifier': verifier
	})
}

// refresh exchanges a refresh token for a new token set.
pub fn (c &Client) refresh(refresh_token string) !TokenSet {
	return c.token_request(map[string]string{
		'grant_type':    'refresh_token'
		'refresh_token': refresh_token
		'client_id':     c.config.client_id
	})
}

fn (c &Client) token_request(form map[string]string) !TokenSet {
	mut data := form.clone()
	if c.config.client_secret != '' {
		data['client_secret'] = c.config.client_secret
	}
	resp := c.transport.post(c.endpoint('/oauth/token'), {
		'Content-Type': 'application/x-www-form-urlencoded'
		'Accept':       'application/json'
	}, http.url_encode_form_data(data))!
	body := check_response(resp)!
	return json2.decode[TokenSet](body, json2.DecoderOptions{})
}

// revoke invalidates an access or refresh token (RFC 7009).
pub fn (c &Client) revoke(token string) ! {
	mut form := map[string]string{
		'token':     token
		'client_id': c.config.client_id
	}
	if c.config.client_secret != '' {
		form['client_secret'] = c.config.client_secret
	}
	resp := c.transport.post(c.endpoint('/oauth/revoke'), {
		'Content-Type': 'application/x-www-form-urlencoded'
	}, http.url_encode_form_data(form))!
	check_response(resp)!
}

// userinfo returns claims for an access token.
pub fn (c &Client) userinfo(access_token string) !UserInfo {
	resp := c.transport.get(c.endpoint('/userinfo'), {
		'Authorization': 'Bearer ${access_token}'
		'Accept':        'application/json'
	})!
	body := check_response(resp)!
	mut info := json2.decode[UserInfo](body, json2.DecoderOptions{})!
	if info.name == '' {
		info.name = info.name_from_additional()
	}
	if info.avatar == '' {
		info.avatar = info.avatar_from_additional()
	}
	return info
}

// fetch_jwks downloads the authority's public keys.
pub fn (c &Client) fetch_jwks() !Jwks {
	resp := c.transport.get(c.endpoint('/oauth/jwks.json'), {
		'Accept': 'application/json'
	})!
	return parse_jwks(check_response(resp)!)
}

// verify_token verifies a token against the authority JWKS and validates its
// claims. When opts.issuer is empty, the authority's node id is read from the
// discovery document and used as the expected issuer.
pub fn (c &Client) verify_token(token string, opts VerifyOptions) !TokenClaims {
	issuer := if opts.issuer == '' { c.discovery()!.node_id } else { opts.issuer }
	jwks := c.fetch_jwks()!
	return verify_jwt(token, jwks, VerifyOptions{
		issuer:          issuer
		audience:        opts.audience
		now:             opts.now
		clock_skew_secs: opts.clock_skew_secs
		require_exp:     opts.require_exp
		nonce:           opts.nonce
	})
}

// authorization_bearer extracts a bearer token from an Authorization header.
pub fn authorization_bearer(header string) ?string {
	value := header.trim_space()
	if value.len < 8 {
		return none
	}
	if !value[..7].to_lower().starts_with('bearer ') {
		return none
	}
	token := value[7..].trim_space()
	if token == '' {
		return none
	}
	return token
}

// encode_query builds a URL query from a map, in sorted key order so the
// output is deterministic (useful for signatures and tests).
pub fn encode_query(params map[string]string) string {
	mut keys := params.keys()
	keys.sort()
	mut parts := []string{}
	for key in keys {
		parts << '${urllib.query_escape(key)}=${urllib.query_escape(params[key])}'
	}
	return parts.join('&')
}

// check_response returns the body of a 2xx response or an ApiError.
fn check_response(resp HttpResponse) !string {
	if resp.status >= 200 && resp.status < 300 {
		return resp.body
	}
	code, description := parse_error_body(resp.body)
	return ApiError{
		status:      resp.status
		error_code:  code
		description: description
	}
}

struct OAuthErrorPayload {
	error             string
	error_description string
}

fn parse_error_body(body string) (string, string) {
	payload := json2.decode[OAuthErrorPayload](body, json2.DecoderOptions{}) or {
		return '', body
	}
	return payload.error, payload.error_description
}
