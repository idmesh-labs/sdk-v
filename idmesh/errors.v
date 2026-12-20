module idmesh

// ApiError is returned for non-2xx answers of the authority.
pub struct ApiError {
pub:
	status      int
	error_code  string
	description string
}

// msg implements the IError interface.
pub fn (e ApiError) msg() string {
	if e.description != '' {
		return 'idmesh: ${e.error_code}: ${e.description}'
	}
	if e.error_code != '' {
		return 'idmesh: ${e.error_code} (HTTP ${e.status})'
	}
	return 'idmesh: HTTP ${e.status}'
}

// code implements the IError interface; it mirrors the HTTP status.
pub fn (e ApiError) code() int {
	return e.status
}
