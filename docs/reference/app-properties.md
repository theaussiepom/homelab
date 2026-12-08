# Application properties

Set library defaults in `app_profiles.<id>.properties` and override them in `apps.<id>.properties`. The compiler merges these objects by direct key, then checks the result against the selected adapter's fields below. An omitted optional property has no effect unless its reference states a default. Unknown properties are rejected.

## Renovate and owned application databases

The `renovate` adapter requires `database: {name, user}` and `repositories`. PostgreSQL optionally accepts `application_database: {app: renovate_instance}` to own that consumer's dedicated database and role. The [complete Renovate contract](renovate.md) defines every field, secret, dependency, first-installation refusal and later-update behavior. No database is implicitly created by a connection alone.

## Network and home adapters

| Adapter | Fields and constraints |
| --- | --- |
| unbound | Optional publish_port is an integer 1–65535; the published guest-loopback port defaults to 5335. |
| pihole | Optional `web_authentication: forward-auth` selects persistent proxy-only web authentication. See [Pi-hole web authentication](#pihole-web-authentication). Exposures supply managed DNS records, and one explicit DNS upstream connection is required. |
| homeassistant | Optional mdns requires interface and startup IDs. It needs a physical interface, a selected read-only /startup storage role, retained lifecycle and exactly the NET_ADMIN runtime capability. |
| node_red | Accepts an empty object only. Runtime and authentication selections determine the settings wrapper. |
| mqtt | password_file is optional and must match /mosquitto/config/[A-Za-z0-9_.-]{1,100}, excluding the . and .. filenames. It is required when serving a managed MQTT Explorer account. |
| mqtt_explorer | connection_name is required: one nonempty line of at most 100 characters. Broker and outpost connections and the app's own HTTPS origin are also required. |
| windfront | Required ordered `instances` list binds each plain display name to a declared HTTP connection. See the [standalone WindFront contract](windfront.md). |
| music_assistant | Empty object only |
| scrypted | Empty object only; decoder and NAS admission are fixed adapter checks |
| otbr | Explicit UART baud rate, hardware flow control and log level; physical placement binds the radio, local state and Thread infrastructure VLAN. See [physical hosts](physical-hosts.md). |
| mariadb / influxdb | Empty object only |

## Authentik and Zabbix

Both adapters require `database: {name: sql_id, user: sql_id}`. Each SQL ID must match `[a-z][a-z0-9_]{0,62}` and cannot be postgres, template0 or template1. The database connection must use PostgreSQL on port 5432.

Authentik additionally accepts:

- `smtp`: `host` and `from` are required, each a single nonempty line of at most 253 characters. `port` is required and must be 1–65535. The required `use_tls` and `use_ssl` fields must be Booleans and cannot both be true. `username` is required and must be a single line of at most 256 characters; it may be empty. Optional `timeout` must be an integer from 1 through 300.
- `callbacks: {evidence: id}`: selects existing identity-callbacks evidence that identifies the provider and application metadata and the exact callback additions. It does not provision an IdP generally.

Image-backed stack profiles default to `image_update: standard`. The compiler writes the effective hook into each app's runtime packet. Native packages follow their existing lifecycle. An instance cannot set this profile field. The Authentik profile explicitly declares `image_update: release-series` and supplies its own `apps/authentik/image-update.yaml` with the upstream release repository, image repository and ordered service roles. Source validation rejects a missing Authentik hook and a release-series selection in another profile.

For Authentik, `properties.upgrade_path` records the accepted image, the latest stable patch of each intervening release series and the exact target from the stack image catalogue. Include an available patch or digest update to the source series on the way to a later series. Each entry identifies an official GHCR image by tag and digest. The first pin must match the accepted deployment. The final pin must match the catalogue image for both server and worker, or compilation fails. An unchanged image needs no maintenance stage. A new installation uses the catalogue image directly.

Guest preparation checks the existing storage paths. When retained Authentik binds its `data` role to a volume, the Identity phase verifies the previous Compose layout before creating the new directory. It then checks all application paths before starting the upgrade. A `root_path` binding requires an existing directory during guest preparation.

The Identity phase checks the running images, container health, migrations and existing registrations at each checkpoint. An interrupted schema upgrade requires reconciliation with the matching database recovery point. The final web check retains its normal place after the guest jobs.

Zabbix accepts no other properties. Configuration checks allow a selected `database_password` role when root monitoring is absent, but ordinary deployment does not support that configuration. App preparation currently requires the credential owned by root monitoring and its exact monitoring files, with no selected scalar password. Root monitoring generates and owns the credential, and rejects a duplicate selected role.

## PostgreSQL

The optional `client_access` list preserves order, defaults to [] and accepts at most 128 entries. Each entry requires `source: {app: id, interface: role}`, `database: all`, `user: all` and `method: scram-sha-256`. The selected source must provide a unique physical IPv4 address that is neither loopback nor link-local. These fields do not accept arbitrary HBA lines. Deployment also checks the actual listeners, account identities and existing data.

## Traefik

| Field | Shape / default / constraints |
| --- | --- |
| dashboard | Optional Boolean; defaults to false |
| provider | Optional in structural validation but required by the current rendered adapter. Requires context ID and token_id. |
| provider.token_id | Non-whitespace realm-qualified identity with one ! suffix, e.g. synthetic reader@pve!discovery |
| provider.discovery | Optional object accepting only local_directory, mirror_directory and scope |
| discovery directories | Distinct canonical absolute paths ending in /service-discovery |
| discovery.scope | Required literal `all-guests`; verifies retained read-only metadata access for current and future guests. No default. Old `guests` and `owner_sha256` fields are rejected. Routing still requires configured Notes labels; see [discovery ownership](../../proxmox/bootstrap/SERVICE-DISCOVERY.md). |
| acme | Optional in structural validation but required by the current adapter. Requires email and resolvers. |
| acme.email | Non-whitespace email with one @ and dotted domain |
| acme.resolvers | 1–3 endpoint references that resolve to unique IPv4 DNS sockets on port 53 using TCP/UDP |
| acme.propagation_timeout_seconds | Optional integer 120–2100; omission preserves the adapter default |
| `acme.fallback_wildcard_domain` | Optional reference to a site `domains` entry with a dotted DNS name of at most 251 characters and a nonnumeric final label. Omit the field to keep Traefik's built-in fallback. Null, IP addresses and literal wildcard names are rejected. |
| private_tls_relays | Optional map of 1–16 named relays. Omission leaves the listener set unchanged. |
| `private_tls_relays.<id>.domain` | Required site domain reference. The relay accepts this TLS server name. |
| `private_tls_relays.<id>.port` | Required TCP listen port from 1 through 65535. Each relay on the app needs a distinct port. |
| `private_tls_relays.<id>.client` | Required `{app: id, interface: role}` reference to one physical IPv4 client interface. |
| `private_tls_relays.<id>.target` | Required endpoint reference at a distinct IPv4 address. Passthrough requires HTTPS. A relay with a transport accepts TCP or HTTPS. |
| `private_tls_relays.<id>.transport` | Optional named TLS transport. With this field, Traefik terminates client TLS and opens a new TLS connection to the target. The transport must declare a server name and either context trust or a public certificate. Without this field, Traefik forwards TLS unchanged. |

The current adapter requires the selected `cloudflare_dns_token` and `proxmox_token` roles; a route selecting `cloudflare-source` middleware also requires `cloudflare_origin_token`. Use the canonical [private-role inventory](identity-and-secrets.md#adapter-private-roles) and [Cloudflare boundary requirements](policies.md#cloudflare-source-boundary) when selecting those inputs. It obtains provider trust and the API endpoint from its context, and route-specific CAs from transport policies. You cannot supply those CAs through arbitrary runtime files.

Select `acme.fallback_wildcard_domain` to issue one certificate for the direct
subdomains of the selected name using the existing Let's Encrypt DNS challenge.
The DNS credential must already be able to manage the challenge for this name.
Traefik uses the certificate when it has no matching certificate for the
requested name. Once issuance succeeds, a direct subdomain that already resolves
to ingress and has no matching router gets Traefik's normal HTTPS 404. This
setting creates no DNS records, routers or access rules. The wildcard covers
one label below the selected name.

After first installation or a change through CD, verify certificate trust,
an unmatched hostname and existing protected routes on the deployed ingress.
Issuance can finish after Traefik starts. Omitting the setting on a later
deployment removes the explicit fallback selection. Traefik can still serve a
matching wildcard from its retained ACME store.

A private relay requires the `management_interface` role at an address distinct
from the frontend. Reference the relay ID as an app endpoint when declaring
firewall policy. A passthrough relay exports an HTTPS endpoint for client
connections. A relay with a transport exports a TCP endpoint. Traefik accepts
only the selected client address and TLS name on the private listener.
Terminated relays use the existing ACME resolver and keep upstream trust
scoped to the selected transport. Replace the transport certificate through
CD if the backend rotates it. Deploy the listeners and policy before changing
client resolution. Verify both TLS identities and actual application traffic.

## Zigbee2MQTT

The required `adapter` must match `[a-z][a-z0-9_-]{0,62}`, and the required `mqtt_base_topic` must match `[a-zA-Z0-9][a-zA-Z0-9/_-]{0,127}`. The app also requires retained lifecycle, a declared serial coordinator, a broker connection and the exact settings owned by the adapter. Commissioning a new radio is unsupported.

| Property | Presence / default | Effect |
| --- | --- | --- |
| `watchdog` | Optional string; only `default` is accepted. Omission leaves the environment variable unset. Null, Booleans and custom delays are rejected. | Sets `Z2M_WATCHDOG=default` on the owned Zigbee2MQTT container. |

The [upstream watchdog](https://www.zigbee2mqtt.io/guide/installation/15_watchdog.html) retries recognized soft failures internally after 1, 5, 15, 30 and 60 minutes, then exits after repeated failed recovery. It requires an initial successful start and respects deliberate stops and configuration errors. Enabling it through protected CD can recreate the service; it preserves the image, coordinator, network identity, data and MQTT settings. It does not commission a radio or establish that an underlying serial fault is fixed.

## Bitwarden

Bitwarden requires `issuer: {protocol: http|https, domain: site_domain_id}`, a `database_name` matching `[A-Za-z0-9_]+`, and positive integers for `data_uid/data_gid`. It supports retained lifecycle only and requires an owned HTTPS origin, a MariaDB connection on port 3306 and the file role runtime_environment. Select its image through software declarations; local image IDs, environment checksums and file locators are not accepted properties. Runtime input must follow the exact homelab-bitwarden-runtime-v2 format. Previously sealed v1 input remains read-only history.

Set optional `domain_source: origin` to take the running vault's hostname from
the selected HTTPS exposure. Omission requires the original file's `BW_DOMAIN`
to equal that hostname. Null and other values are refused. With the selection,
CD preserves the sealed input and renders the selected hostname into the
application's environment. If a nonempty explicit vault URI is present, it must
match the retained or selected origin and is rendered to the selected origin.
The retained credentials, database endpoint, numeric owner and identity issuer
continue through their usual checks.

Use this property with a planned change to an existing vault's HTTPS exposure.
After startup, the backend check verifies that the API advertises the selected
vault, API, identity, notifications and SSO origin. Verify client HTTPS and
alternate sign-in separately, then re-enrol WebAuthn credentials for the new
hostname. Return the public exposure to the previous hostname through CD if the
cutover needs to be reversed.

### Web vault branding

On a retained Bitwarden app, optional `properties.web_theme` takes a `name` and `short_name`
(1–48 English letters, digits, spaces or hyphens, beginning with a letter or
digit), `palette: plum`, `icon` and `banner`. Each image record takes a
positive integer GitHub release `asset_id` in the calling site repository and the lowercase SHA-256 of those
bytes in `sha256`. Supply a PNG icon and a wide WebP banner, each up to
512 KiB. The site records both digests. The application phase verifies the downloaded bytes before rendering. The short name supplies the browser tab and English sign-in text.

Deployment derives the index and English labels from the selected official
image and mounts the generated files read-only. The stylesheet applies across
the web vault. Login and unlock screens display the banner. An incompatible
vendor shell stops theme preparation before application startup. Remove the
property and redeploy to restore the vendor assets. Fresh commissioning has
the same retained-vault prerequisite as the base profile.

## PegaProx and WiNet

PegaProx requires `trusted_proxy: {app: id, interface: role}`. That reference must select a Traefik role with a physical private IPv4 address different from the PegaProx web address. Unspecified, loopback, link-local and multicast addresses are rejected. The database_key file must still be selected. The Pega backend web listener also requires a private management address.

### PegaProx provider trust

`apps.<id>.properties.trust_proxmox_ca` is an optional Boolean, defaulting to `false` when omitted. Null, strings and numbers are rejected. When `true`, the app's `proxmox` connection must select the same HTTPS address and port as its guest context's `api_endpoint`; a mismatch raises `component.pegaprox-provider-trust`. A missing connection raises `component.reference`. The compiler selects that context's existing `trust.ca_file`; this property accepts no certificate value, file path or alternate authority.

Protected CD verifies the context input and installs its public CA and a fixed startup helper as read-only files for the image's user. The helper appends the CA to the stock image's existing certificate bundle in the container's `/tmp` tmpfs, sets `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE`, and executes the official Python entry point with its arguments. It preserves the image, original trusted roots, non-root user and read-only filesystem. The added CA applies to every TLS client using these environment settings, including OIDC. Select a context CA that the application should trust for its outbound HTTPS connections. The context CA must contain only public PEM certificates, include a certificate authority and be at most 65536 bytes; malformed input stops deployment. The stock image bundle must be valid and at most 1 MiB. No private key is accepted.

The isolated stock-image fixture verifies the SSL/Requests runtime and its TLS refusals; actual PegaProx manager connections require separate target verification.

The selected PegaProx image must retain `/app/pegaprox_multi_cluster.py` and `/etc/ssl/certs/ca-certificates.crt`. Qualify those interfaces when updating the image. Later CD runs recreate the same trust configuration; omitting or disabling the property returns to the image's standard startup and trust store. This can disconnect clusters that require the private CA. It does not change cluster records, enable TLS verification in an existing record, create a Proxmox credential or register a cluster. Those native application operations remain separate from deployment. The complete library [edge/manager example](https://github.com/theaussiepom/homelab-stack/blob/main/examples/catalogue/edge-management.yaml) selects this property; verify native certificate/hostname checks, cluster inventory and OIDC login separately after deployment.

### WiNet properties

WiNet requires `mqtt_prefix` matching `[a-zA-Z0-9][a-zA-Z0-9/_-]{0,127}`. Its broker connection must use MQTT on port 1883, and its inverter connection must use HTTPS with an IPv4 address on port 443. Unspecified, loopback, link-local and multicast addresses are rejected. The options file must follow the exact vendor options and credential format. Arbitrary endpoints, environment overrides and multiple inverters are unsupported.

## CloudBeaver

| Property | Type / constraint |
| --- | --- |
| server_name | Required single nonempty line ≤100 |
| recovery_admin | Required `[a-z][a-z0-9_-]{2,63}` |
| heap_mib | Required integer 256–16384 |
| auth_headers | Required object containing user/team. Header names must start with X-, be at most 63 characters and differ when compared without case. Reserved forwarded-for/proto/host/port and real-ip headers are rejected. |
| connections | Required named map of 1–24 roles, matching resolved PostgreSQL/MariaDB connections |
| connections.<role>.name | Required single nonempty line ≤100 |
| connections.<role>.database | Required single line ≤128; empty allowed |
| connections.<role>.sslmode | disable/prefer/require. Required for unmanaged PostgreSQL; forbidden for managed connections and MariaDB. |
| mariadb_jdbc | Selected only by the library. Required when managed MariaDB exists and forbidden otherwise. |

CloudBeaver accepts at most 16 unmanaged and 8 managed connections, with a total limit of 24. Compiling the complete configuration also requires **at least one managed connection**, because account binding requires a nonempty set of managed administrators. Unmanaged connections may accompany that set. An unmanaged-only properties object can pass structural validation but is not a supported complete configuration.

The JDBC object contains exactly version, sha256 and image_filename. The version must be 3.5.N, where N is 11–999. SHA256 must contain 64 lowercase hexadecimal characters. The filename must match that version's JAR or the fixed compatibility filename mariadb-java-client-3.5.10.jar. The compiler derives the official Maven URL. The library controls this software selection; app properties cannot override it. The retired pgAdmin image is not an active property.

CloudBeaver requires an HTTPS origin it owns and the [authentication variant](identity-and-secrets.md#cloudbeaver-authentication-variants) selected by its profile. Deployment checks protect its recovery administrator, workspace and private files, SQL accounts, HOLDs and private roles. The `cloudbeaver-oidc` variant requires an explicit `public` HTTPS connection to IPv4 ingress port 443 for its gateway/public checks. The `cloudbeaver-forward-auth` variant instead requires the app's forward-auth registration and `recovery_password` secret; its direct backend has no OIDC gateway or required `public` connection. See [Connections](connections.md) for shared connection fields.

For `cloudbeaver-oidc`, declared connection hostnames become `extra_hosts` entries only in its OIDC gateway. Names matching its owned Community service are rejected without regard to case, because they would override the gateway's private backend route. When the identity provider is served by the selected internal ingress, bind its existing domain through `connections.<id>.hostname` on the `public` connection. The gateway then connects to that declared endpoint while retaining the provider URL and TLS hostname verification. Omitting the hostname keeps ordinary DNS resolution; removing or changing it on a later deployment changes the gateway's route and can interrupt sign-in. This does not publish DNS or add a firewall grant. Verify discovery, token exchange and a fresh browser login after deployment; a redirect to the provider alone does not test the return callback.

## Music Assistant

Music Assistant requires an explicit `public` HTTPS connection to IPv4 ingress port 443 and an HTTPS origin it owns. Its HTTPS probe binds the connection’s resolved source address, which must belong to a declared app interface role; this can differ from the local web and player addresses. Local web and stream probes still check their own listeners. The separate `health.source_interface` restriction still selects the web role for the local health check; it does not override the public connection’s source. See [connection source selection](connections.md#connection-source-interface).

Providers and their credentials belong to Music Assistant's live configuration. Deployment does not select providers or restrict their domain names. Its retained-state check still requires the commissioned identity, completed onboarding, declared listener addresses, bounded structured settings, both SQLite database headers and the existing playlists directory. It reads these files without modifying provider settings. Network grants and storage mounts remain deployment-owned.

## Optional listener selections

Pi-hole profiles can opt into a separate `web_interface` role with an interface-bound host `web_listener` on TCP 80 and `web_endpoint` through that role. The runtime derives `FTLCONF_webserver_port` from the resolved address and verifies the selected socket, rejecting wildcard or other-address web binds. Selecting the listener alone does not change authentication. DNS listeners, upstreams, data and image remain unchanged. The [Pi-hole FTL reference](https://docs.pi-hole.net/ftldns/configfile/#port) documents the address-and-port setting; a declared endpoint alone does not rebind FTL.

<a id="pihole-web-authentication"></a>
### Pi-hole web authentication

`apps.<id>.properties.web_authentication` is optional and accepts only the string `forward-auth`. Omission emits no password environment setting and leaves Pi-hole's persisted configuration in control; it does not recover an earlier password. Null, an empty string, Booleans and other values are rejected. This property accepts no password or arbitrary environment input.

Selecting `forward-auth` removes Pi-hole's separate local password by rendering `FTLCONF_webserver_api_password: ''` on every deployment. Pi-hole makes environment-owned settings read-only in its UI and CLI. Unlike a one-off empty `pihole setpassword`, this setting survives container restarts. See the [official Docker configuration](https://docs.pi-hole.net/docker/configuration/#setting-the-web-interface-password).

The app must declare `forward_auth`, an owned HTTPS `origin.exposure`, and a separate interface-bound `web_interface` listener. The existing forward-auth binder verifies its Authentik worker, middleware, admission group and single-host registration. Other HTTP exposures to the same app or backend socket are rejected. The site must additionally restrict direct backend access to its ingress and retain its intended client restrictions; this property grants no network access and does not verify a live firewall or user sign-in.

Example **app fragment**, requiring those bindings in the surrounding complete site:

```yaml
properties:
  web_authentication: forward-auth
```

This is an explicit authentication change for an already managed Pi-hole installation, not an import or initial configuration generator. Ordinary CD recreates the Pi-hole container when its Compose environment changes, which briefly interrupts DNS. Persistent configuration, gravity data, client groups, upstream and service identity stay on their existing mounts. Removing the property later relinquishes environment ownership; it does not restore the former password, and Pi-hole may generate a password at startup. Review that reversal explicitly. Verify protected admin access, an unauthenticated SSO challenge, denied untrusted clients and DNS after deployment. Compiler tests and [renderer tests](../../proxmox/applications/tests/test_separate_web_listeners.py) establish source behavior only.

A retained Home Assistant profile can explicitly declare `web_interface` and `transition_web_interface`, each with its corresponding interface-bound host TCP 8123 listener and endpoint. This opt-in dual-web check requires both distinct declared IPv4 sockets plus `127.0.0.1`; it permits optional `::1` and rejects wildcard or additional addresses. Its ordinary loopback HTTP/API probe remains unchanged. Prepare the matching HTTP settings through the supported configuration path before deployment: declaring listeners does not rewrite Home Assistant configuration, environment, data or authentication. Existing single-web profiles and other apps retain their original checks.

## Changes and validation

Use these fields to configure the adapter; they do not accept vendor commands or arbitrary Compose options. Runtime validation and ownership checks determine which public metadata may change while protecting persistent data, private files and credentials, process identities and public origins. A valid property value does not guarantee that a change can be applied without interruption. Review [Lifecycle](lifecycle.md), the selected library profile and the actual deployment plan, then verify the service result.

## Worked property objects

Each value below is a complete **effective properties object for the named adapter**. Choose the one for your adapter and put it under `apps.<id>.properties`, or let the library supply some direct keys. The surrounding app and site must declare the referenced IDs. These examples pass property validation; they are not whole apps and do not establish support for a complete profile, target commissioning or working external services.

<!-- example: properties-adapters -->
```yaml
unbound:
  publish_port: 5335
pihole: {}
homeassistant:
  mdns:
    interface: web_interface
    startup: startup
node_red: {}
mqtt:
  password_file: /mosquitto/config/passwords
mqtt_explorer:
  connection_name: Example broker
music_assistant: {}
scrypted: {}
otbr: {baudrate: 460800, flow_control: true, log_level: 6}
windfront: {instances: [{connection: primary, name: Floor one}]}
mariadb: {}
influxdb: {}
authentik:
  database:
    name: example_identity
    user: example_identity
  smtp:
    host: mail.example.invalid
    port: 587
    use_tls: true
    use_ssl: false
    from: identity@example.invalid
    username: ""
    timeout: 30
zabbix:
  database:
    name: example_monitoring
    user: example_monitoring
renovate:
  database: {name: updates, user: updates}
  repositories: [example-owner/example-repository]
postgresql:
  client_access:
    - source:
        app: client
        interface: database_interface
      database: all
      user: all
      method: scram-sha-256
traefik:
  dashboard: false
  provider:
    context: lab
    token_id: reader@pve!discovery
  acme:
    email: ops@example.invalid
    resolvers:
    - external: dns
zigbee2mqtt:
  adapter: zstack
  mqtt_base_topic: example/zigbee
  watchdog: default
bitwarden:
  issuer:
    protocol: https
    domain: vault
  database_name: example_vault
  data_uid: 1000
  data_gid: 1000
pegaprox:
  trusted_proxy:
    app: ingress
    interface: web_interface
winet:
  mqtt_prefix: example/inverter
cloudbeaver:
  server_name: Example database browser
  recovery_admin: recovery_admin
  heap_mib: 512
  auth_headers:
    user: X-Example-User
    team: X-Example-Team
  connections:
    reporting:
      name: Reporting
      database: reports
      sslmode: require
```

The CloudBeaver `reporting` example describes an **unmanaged PostgreSQL** connection. Declare its connection and existing credential separately. A managed connection omits `sslmode` and uses its managed account, so do not copy that key into managed PostgreSQL or any MariaDB metadata. To complete a supported CloudBeaver app, include at least one managed database connection and account, plus the public connection, OIDC and origin prerequisites above.

The Home Assistant mDNS example requires retained lifecycle and its supported storage, capabilities and runtime selections. MQTT requires its probe file. Passing property validation does not add first-installation support to any of the retained-only apps above.

For a practical change, increase CloudBeaver `heap_mib` to 768 and review the selected container budget; changing the property does not allocate RAM for you. **Invalid variations:** property validation rejects setting both SMTP TLS flags to true, `data_uid: true`, a newline in MQTT Explorer's connection name, or an unknown `image_id` on Bitwarden. Changes to credentials and data identities remain subject to the [rules protecting private inputs](identity-and-secrets.md#protected-material-continuity).

[Reference index](README.md) · [Apps](apps.md)
