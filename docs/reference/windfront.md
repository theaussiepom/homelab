# Standalone WindFront

The `windfront` application adapter serves the official Zigbee2MQTT WindFront browser interface and proxies WebSocket connections to explicitly selected existing Zigbee2MQTT servers. It owns a UI container, a private Compose network and one generated `windfront-nginx.conf` file. It does not own a coordinator, MQTT connection, Zigbee configuration or persistent application data.

This page defines `homelab-components-v1` application properties. The library supplies interfaces, listeners, resource bounds and an immutable image. The site supplies placement, named [connections](connections.md), access policy and labels. See [application definitions](apps.md) for the enclosing configuration.

## Property index

| Path | Variant | Presence | Type | Record |
| --- | --- | --- | --- | --- |
| `apps.<id>.properties.instances` | windfront | Required | array | [Instances](#instances) |
| `apps.<id>.properties.instances[].connection` | windfront | Required | string reference | [Connection](#connection) |
| `apps.<id>.properties.instances[].name` | windfront | Required | string | [Display name](#display-name) |

Unknown fields, null values and empty lists are refused. No property has an implicit default. A library profile may omit properties until the site supplies them.

## Instances

`instances` is an ordered list of 1–16 objects, each containing exactly `connection` and `name`. The first entry is the default source. Connections and names must be unique; two entries resolving to the same IP/port are also refused. The selected connection set must exactly equal the entries in this list.

## Connection

`connection` references a connection role declared by the selected profile, using `[a-z][a-z0-9_-]{0,62}`. The connection must resolve to an HTTP endpoint with a canonical IPv4 address and TCP port 1–65535. Unspecified, loopback, multicast, link-local and reserved destinations are refused. The backend must expose its WebSocket API at `/api`; other base paths and HTTPS backends are not supported by this adapter. Account, credential and transport overrides are refused. A reference creates neither a firewall grant nor an execution dependency.

Backend frontend support must remain enabled. A configured backend token can be supplied through WindFront's ordinary browser authentication; the deployment does not embed tokens in public environment files. Ingress authentication and client restrictions must protect both the page and its WebSocket paths. Do not expose the backend listener directly to untrusted clients.

## Display name

`name` is a case-sensitive display label of 1–64 ASCII letters, digits, spaces, underscores or hyphens, starting with a letter or digit and without trailing spaces. Commas, quotes, interpolation characters and line breaks are refused because labels are inserted into the upstream browser asset. The label changes no backend identity, MQTT topic, friendly name, device or pairing.

## Resolution and runtime

The framework derives opaque `source-N/api` browser URLs, `Z2M_API_NAMES` and `USE_PROXY=true`. Its generated nginx configuration replaces the image's generic proxy with exact `/ws-proxy/source-N/api` locations. Each location connects only to its declared literal backend and `/api` path. Other proxy destinations return 404; non-WebSocket requests to an allowed API path return 400. Query arguments remain available for backend token authentication. Ingress session cookies and Authorization headers are not forwarded to the Zigbee server; access logging is disabled to avoid recording query tokens.

The container listens on 8080 internally and publishes only the profile's selected guest socket. It retains the upstream entrypoint, whose environment substitution requires a writable image filesystem. It uses standard Docker capabilities so nginx can prepare its directories and drop worker privileges; additional capabilities and user overrides are refused, and privilege escalation is disabled. Its only bind mount is the generated read-only nginx configuration. Each app uses the existing runtime-file ownership and protected deployment protocol.

## Example and invalid inputs

This is an **application-property fragment**, not a complete site:

```yaml
properties:
  instances:
  - {connection: primary, name: Floor one}
  - {connection: secondary, name: Floor two}
```

The [library's complete composition](https://github.com/theaussiepom/homelab-stack/blob/main/examples/catalogue/windfront.yaml) supplies the guest, profile, connections and policy. Replacing a name with `Floor,one` fails property validation with `component.property`. Referring to an absent role, repeating an endpoint, using an unsupported transport or adding unused connections fails binding with `component.connection-target`. Correct the declared source; do not weaken the generated proxy.

## First installation

Select `lifecycle: fresh` for a new UI on a supported Docker guest. There is no state import or coordinator commissioning. Its HTTP readiness check verifies only that the page is served. Confirm authenticated ingress, both live sources and source selection separately; inspecting Permit join choices does not require opening pairing.

## Later deployments

Keep the UI's owned project and runtime directory stable. Leave the original `fresh` lifecycle in place for ordinary updates. Changes may recreate only this UI container; the adapter does not restart or reconfigure its Zigbee servers. Prove the shared URL before retiring older UI routes. Disabling a backend's own page serving is a separate backend change and must preserve its API and continuity requirements.

## Verification

[Contract tests](../../proxmox/applications/tests/test_windfront.py) exercise accepted and unsafe values, resolved peers, runtime isolation and actual protected payload preparation. The complete library example exercises the real compiler. Disposable HTTP/WebSocket tests and target checks establish different layers; source tests do not prove radio connectivity, authentication or device operation.

[Reference index](README.md) · [Connections](connections.md) · [Lifecycle](lifecycle.md)
