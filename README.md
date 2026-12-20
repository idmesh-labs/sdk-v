# idmesh-sdk-v

The V SDK for integrating a system with an idmesh authority.

**Status: Phase 1 skeleton.** Configuration and URL helpers only; token
verification, veb middleware and federation helpers arrive in later phases.

## Layout

```
idmesh/            the importable module (`import idmesh`)
examples/basic/    minimal usage
v.mod
```

## Use

From this repository root, local imports resolve automatically:

```sh
v run examples/basic/main.v
```

To make `import idmesh` work system-wide, place the module where V looks for it:

```sh
git clone <this-repo> ~/.vmodules/idmesh
# Windows: git clone <this-repo> %USERPROFILE%\.vmodules\idmesh
```

Host projects can also vendor the `idmesh/` folder directly.

## Example

```v
import idmesh

fn main() {
	client := idmesh.new_client(idmesh.Config{
		authority_url: 'http://10.20.30.40:8080'
		client_id:     'demo'
		redirect_uri:  'http://127.0.0.1:8080/callback'
	})
	println(client.authorize_url('state-123'))
}
```

## Documentation

- [SDK integration](../docs/sdk-integration.md)
- [Protocol](../docs/protocol.md)
- OpenAPI contract: [idmesh-spec](../idmesh-spec/openapi)
