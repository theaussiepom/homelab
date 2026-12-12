# Physical Raspberry Pi hosts

Physical hosts use the same component compiler, application profiles, protected
workflow and ordinary deployment custody as Proxmox guests. The physical backend
registers an already bootstrapped machine. It cannot install an operating system,
allocate provider disks or adopt an existing installation.

The initial supported platform is Raspberry Pi 4, ARM64 Raspberry Pi OS Lite
(Debian 13), with its ext4 root on a USB or NVMe SSD. OS upgrades and automatic
reboots are outside this contract. The supported application adapters are `otbr`
and `unbound`; another adapter requires its own physical placement qualification.

## Ownership and bootstrap boundary

The Mac operator exports a settings file from clean, mutually selected framework,
stack and site revisions. `physical_flash.py prepare` selects the current official
Lite ARM64 image, verifies compressed and extracted checksums, creates the fleet
access key if absent, and creates a separate host key for this Pi. Its private
bundle contains the image and standard cloud-init seed. Preparation never accesses
a block device. The separate `write` operation requires an explicit external USB
whole disk and exact disk confirmation, refuses APFS/system media, invokes the
installed Raspberry Pi Imager once, and records its result. A write result does
not prove first boot.

Cloud-init owns only hostname, locked nonroot deployment account, SSH identities,
the tagged management VLAN and its default route, timezone and Python readiness.
The fleet private key stays off the Pi. CD verifies completed cloud-init, board,
architecture, SSD identity, the exact bootstrap receipt and the pre-pinned host
key before any configuration. Subsequent CD must match that registered machine.

Ansible then owns declared packages, additional NetworkManager VLAN profiles,
the scoped nftables table, application configuration and monitoring. Management
networking is immutable bootstrap input. The standard NetworkManager, nftables
and Docker units handle boot. No legacy fleet service or second deployment
controller runs on the Pi.

## Source definitions

`host_templates` in the library select the supported `platform`, finite
`resources`, optional named `software` and `runtime` selections, and optional
`monitoring`. A site `hosts` entry binds a template to a `raspberry-pi` context,
stable string identity, Ethernet MAC, tagged interfaces and local SSD roots.
Applications select exactly one `host` or `guest`. Physical hosts never receive
a synthetic VMID, Proxmox token or OpenTofu guest resource.

The physical context declares `ssh_user`, `trust.known_hosts_directory`,
`trust.bootstrap_directory`, one `credentials.ssh_private_key` reference,
`paths.state_root`, DNS endpoint references and an optional timezone. Every
physical network declares `parent: eth0`, an explicit VLAN and IPv4 subnet.
Exactly one management interface has a gateway/default route. Additional VLANs
have no default route; their IPv6 mode is `disabled`, `link-local` or `auto`.
Thread infrastructure requires `auto` for router advertisements and SLAAC.

Each host declares `context`, `template`, `lifecycle`, `identity.hostname`,
`ethernet_mac`, `interfaces`, `control_interface` and `root_paths`. Optional
display name, package/runtime selections, network policy, timezone, monitoring,
and DNS use the shared component forms. Local data roots stay under
`/srv/homelab`; network mounts cannot substitute for the SSD application state.
There is no physical `backup` enrollment field in this initial deployment API.
Pi-local service-aware capture and NAS intake are a separate backup capability;
the Proxmox PBS worker must not be installed on a physical Pi.

## Canonical fields

All objects reject unknown keys and null values. Required fields have no
implicit default. IDs and paths follow the [shared scalar rules](supporting-types.md#scalar-and-path-types).
Omitted optional collections select nothing. An absent `hosts` section leaves
a guest-only site's normalized source unchanged. Physical host IDs match
`[a-z][a-z0-9-]{0,62}`, without underscores, and cannot collide with guests or
reserved workflow job names. Templates can use complete `kind: host-template`
sources; hosts can use `kind: host` sources.

### Physical context

| Full path | Presence and type | Constraints, default and effect |
| --- | --- | --- |
| `contexts.<id>.backend` | required string | Exactly raspberry-pi; excludes PVE provider and backup-path fields. |
| `contexts.<id>.ssh_user` | required ID | Nonroot account; must match bootstrap. |
| `contexts.<id>.trust` | required closed object | Exactly known_hosts_directory and bootstrap_directory. |
| `contexts.<id>.trust.known_hosts_directory` | required absolute path | Per-host pre-pinned SSH trust on the runner. |
| `contexts.<id>.trust.bootstrap_directory` | required absolute path | Per-host public flasher receipts on the runner. |
| `contexts.<id>.credentials` | required closed object | Exactly ssh_private_key. |
| `contexts.<id>.credentials.ssh_private_key` | required ID | Site file-type secret source for the fleet access key. |
| `contexts.<id>.paths` | required closed object | Exactly state_root. |
| `contexts.<id>.paths.state_root` | required absolute path | Private controller custody root; host IDs partition operations. |
| `contexts.<id>.dns_servers` | required endpoint-reference list | One to three named IPv4 resolver endpoints. |
| `contexts.<id>.runtime_dns_servers` | optional endpoint-reference list | One to three; omission uses control DNS. Shared application DNS semantics apply. |
| `contexts.<id>.timezone` | optional timezone string | Host override wins, then context value, then Etc/UTC. |

### Host template

| Full path | Presence and type | Constraints, default and effect |
| --- | --- | --- |
| `host_templates.<id>.platform` | required closed object | Exactly board, architecture, os and release. |
| `host_templates.<id>.platform.board` | required string | raspberry-pi-4. |
| `host_templates.<id>.platform.architecture` | required string | aarch64. |
| `host_templates.<id>.platform.os` | required string | raspberry-pi-os. |
| `host_templates.<id>.platform.release` | required string | 13. A future major release requires qualification. |
| `host_templates.<id>.resources` | required closed object | Exactly cpu_cores, memory_mib and os_reserve_mib; admission budgets, not hardware resizing. |
| `host_templates.<id>.resources.cpu_cores` | required integer | 1–4; booleans refused. |
| `host_templates.<id>.resources.memory_mib` | required integer | 256–8192 MiB. |
| `host_templates.<id>.resources.os_reserve_mib` | required integer | 256–8192 MiB and strictly below total memory. |
| `host_templates.<id>.software` | optional unique ID list | Omitted []; named library software selections. |
| `host_templates.<id>.runtime` | optional unique ID list | Omitted []; named library runtime selections. |
| `host_templates.<id>.monitoring` | optional profile reference | Linux/Docker only; requires shared site Zabbix and controller custody root. |

### Physical network

| Full path | Presence and type | Constraints, default and effect |
| --- | --- | --- |
| `networks.<id>.context` | required ID | A declared physical context; selects this variant. |
| `networks.<id>.cidr` | required IPv4 CIDR | Shared canonical subnet rules. |
| `networks.<id>.parent` | required string | Exactly eth0; no bridge field. |
| `networks.<id>.vlan` | required integer | Tagged VLAN 1–4094; null/untagged refused. |
| `networks.<id>.gateway` | optional IPv4 address | Same-subnet host address, required for the management default route. |

### Physical host

| Full path | Presence and type | Constraints, default and effect |
| --- | --- | --- |
| `hosts.<id>.context` | required ID | Declared physical context. |
| `hosts.<id>.template` | required ID | Library host template. |
| `hosts.<id>.lifecycle` | required enum | fresh or retained; retained requires genuine prior ownership and never imports a legacy Pi. |
| `hosts.<id>.identity` | required closed object | Exactly hostname. |
| `hosts.<id>.identity.hostname` | required string | 1–63 lowercase letters, digits or hyphens, beginning with a letter. |
| `hosts.<id>.ethernet_mac` | required string | Lowercase colon-separated unicast MAC; unique across physical hosts. |
| `hosts.<id>.interfaces` | required named map | 1–16 entries; no duplicate VLAN or physical address. |
| `hosts.<id>.interfaces.<role>.network` | required ID | Physical network in the same context. |
| `hosts.<id>.interfaces.<role>.address` | required IPv4 address | Explicit subnet host address; not CIDR, DHCP, network or broadcast. |
| `hosts.<id>.interfaces.<role>.default_route` | optional boolean | Omitted false; exactly the control interface must be true. |
| `hosts.<id>.interfaces.<role>.ipv6` | optional enum | Omitted disabled; disabled, link-local or auto. Management must use disabled. |
| `hosts.<id>.control_interface` | required ID | Selects the declared management role and its only default route. |
| `hosts.<id>.root_paths` | required named map | Local SSD roots; selected application determines required storage roles. |
| `hosts.<id>.root_paths.<role>.path` | required absolute data path | Under /srv/homelab/; roots must not overlap. |
| `hosts.<id>.display_name` | optional text | Omission uses hostname; cosmetic. |
| `hosts.<id>.software` | optional unique ID list | Appends to template selections; conflicts refused. |
| `hosts.<id>.runtime` | optional unique ID list | Appends to template selections; conflicts refused. |
| `hosts.<id>.network_policy` | optional policy-binding list | Omitted []; shared typed rules and explicit interface/endpoint/group bindings. |
| `hosts.<id>.timezone` | optional timezone string | Overrides the context value. |
| `hosts.<id>.dns_servers` | optional nonempty endpoint-reference list | Overrides context control DNS; bootstrap requires at most three unique IPv4 addresses. |
| `hosts.<id>.monitoring` | optional profile reference | Overrides template selection; Linux/Docker only, no database monitor. |

### Application placement and serial ownership

`apps.<id>.host` selects a physical host instead of `guest`; exactly one is
required. Physical `devices.<id>` requires `type: serial`, `context`, `host`
and a canonical `/dev/serial/by-id/...` `path`. It excludes PVE `capability`.
The referenced host must belong to the context and own the consuming app.
One serial device cannot acquire two owners.

### Flasher settings and trust handover

Generated `homelab-physical-onboarding-v1` settings contain exactly `schema`,
`target`, `hostname`, `board`, `architecture`, `ethernet_mac`, `user`,
`timezone`, `management` and `source`. The source object contains exact
40-hex `framework`, `stack` and `site` revisions. Management contains
`parent`, `interface`, `vlan`, `address`, `gateway` and `dns`: the
resolved tagged control interface, canonical IPv4 CIDR/default gateway and one
to three unique IPv4 DNS addresses. These are generated values, not a second
inventory to edit.

The operator accepts only official HTTPS Lite ARM64 cloud-init images for the
supported Trixie baseline. Compressed downloads are bounded to 16 GiB and
extracted images to 64 GiB. Both must exactly match selected sizes and SHA-256
hashes. The two standard seed files embed no executable download or fleet
private key. Private files/directories use owner-only permissions.

Place the bundle's public `bootstrap.json` in the protected host Environment
variable `PHYSICAL_BOOTSTRAP_JSON`. Its 16 KiB bound covers settings, source,
image and both public SSH identities. Supply the matching access private key
through `APPLICATION_SSH_KEY`; do not supply a PVE token. The common binder
verifies the complete receipt before creating runner files. Different existing
bytes cause refusal, never implicit rotation. Each bundle's unique host key
must match the first SSH connection before native configuration.

## Examples and diagnostics

The library's complete synthetic [Thread router example](https://github.com/theaussiepom/homelab-stack/blob/main/examples/catalogue/thread-router.yaml)
binds the host template, physical context, tagged networks, serial device and
application. It compiles offline and intentionally uses nondeployable test
allocations. For operator commands, use [physical onboarding](../guides/physical-onboarding.md).

An untagged network fails `component.physical-tagged-network`; a second
default route or IPv6 on management fails `component.physical-management-route`.
A foreign context fails `component.physical-network-context`; an address/VLAN
collision fails `component.physical-address-conflict`. OTBR's application
binding also requires a separate infrastructure interface with IPv6 auto and
the management REST listener. Correct the declaration; do not widen live
access to bypass a source refusal.

[Component tests](../../blueprints/test_component_physical.py) cover closed
fields, resolution, conflicts, placement and packet rendering.
[Flasher tests](../../blueprints/test_physical_flash.py) use synthetic image
bytes and fake disk/Imager calls; they never erase media.
[Deployment tests](../../proxmox/applications/tests/test_physical_deployment.py)
exercise actual custody and receipts with remote execution replaced by fakes.
None proves actual first boot, radio reachability or backup recovery.

## Network and application limits

The physical firewall requires a scoped management SSH grant before rendering.
It changes only its own nftables table and refuses to overwrite a customized
`/etc/nftables.conf`. Default input, output and forward policy is drop. For OTBR,
forwarding is limited to the Thread interface and its selected infrastructure
VLAN. Site policy must supply the required IPv6 discovery and transport grants.
Existing application-owned NAT rules are not flushed.

OTBR binds one exact serial device, `/dev/net/tun`, local `/data`, the management
REST address and the separate infrastructure VLAN. Its parameters are a supported
UART baud rate, hardware flow-control boolean and log level 0–7. Its restored
Thread state must exist before startup. Deployment never commissions a network,
resets the radio or replaces the dataset. Readiness observes attachment; it does
not establish that every Thread device is reachable.

## First installation and later deployment

Keep a newly described physical host disabled until flash, bootstrap trust and
the consistent migration state are ready. First CD records the verified SSD and
machine identity under its host ID, then follows normal ordered phases. Later CD
uses the same state, locks, immutable receipts, failure holds and rollback checks.
It cannot silently adopt a reflashed host or a different disk. Source compilation
and simulated remote execution are distinct from actual first boot, deployment,
radio connectivity and backup restore acceptance.

[Reference index](README.md)
