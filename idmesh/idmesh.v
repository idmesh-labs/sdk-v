// idmesh is the V SDK for integrating a system with an idmesh authority.
//
// Phase 1 skeleton: configuration and URL helpers only. Token verification,
// middleware and federation helpers arrive in later phases.
module idmesh

pub const version = '0.1.0'

// Config holds the settings a host system needs to talk to its authority.
pub struct Config {
pub:
	authority_url string
	client_id     string
	client_secret string
	redirect_uri  string
	scopes        []string = ['openid', 'profile']
	timeout_secs  int      = 15
}

// Client is the entry point of the SDK.
pub struct Client {
pub:
	config Config
}

// new_client builds a client from a configuration.
pub fn new_client(config Config) Client {
	return Client{ config: config }
}

// discovery_url returns the node metadata endpoint of the authority.
pub fn (c &Client) discovery_url() string {
	return '${c.config.authority_url.trim_right('/')}/.well-known/identity-node.json'
}

// authorize_url returns the browser login URL for the given state.
//
// Phase 1: values are not URL-encoded yet; the authorization flow lands with
// the PKCE implementation.
pub fn (c &Client) authorize_url(state string) string {
	base := c.config.authority_url.trim_right('/')
	return '${base}/oauth/authorize?response_type=code&client_id=${c.config.client_id}&state=${state}'
}
