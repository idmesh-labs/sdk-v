module idmesh

import time

// Config holds the settings a host system needs to talk to its authority.
pub struct Config {
pub:
	authority_url   string
	client_id       string
	client_secret   string
	redirect_uri    string
	scopes          []string = ['openid', 'profile']
	timeout_secs    int      = 15
	clock_skew_secs int      = 300
}

// timeout returns the HTTP timeout as a V duration.
pub fn (c Config) timeout() time.Duration {
	return c.timeout_secs * time.second
}

// validate checks the mandatory fields and returns a descriptive error.
pub fn (c Config) validate() ! {
	if c.authority_url == '' {
		return error('idmesh: authority_url is required')
	}
	if !c.authority_url.starts_with('http://') && !c.authority_url.starts_with('https://') {
		return error('idmesh: authority_url must start with http:// or https://')
	}
	if c.client_id == '' {
		return error('idmesh: client_id is required')
	}
	if c.redirect_uri == '' {
		return error('idmesh: redirect_uri is required')
	}
	if c.timeout_secs <= 0 {
		return error('idmesh: timeout_secs must be positive')
	}
	if c.clock_skew_secs < 0 {
		return error('idmesh: clock_skew_secs cannot be negative')
	}
}
