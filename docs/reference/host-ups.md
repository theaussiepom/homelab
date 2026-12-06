# Proxmox host UPS client

This reference describes the optional `homelab-host-ups-v1` document supplied to
[UPS deployment](../operations/host-ups.md). It is a separate host configuration,
not a guest or a `site.yaml` component. Omitting the document and its deployment
job leaves an unmanaged host alone. Removing a document does not uninstall an
existing monitor; use `enabled: false` through its owner to disable it.

The adapter supports an existing Debian 13 Proxmox host with Debian's
`nut-client` 2.8.1-5+deb13u1. It uses the packaged `nut-monitor.service`, `upsmon`
and `upssched`. It creates no custom service, timer, drop-in, sudo rule or guest
shutdown manager. The NAS owns the UPS driver and server. The host is always a
NUT **secondary**, including when its account permits primary access.

## Complete syntax

The [complete synthetic example](../../proxmox/bootstrap/examples/host-ups.yaml)
contains every field. All fields are required, with no inserted defaults.
Unknown keys, nulls, empty names, booleans in integer fields and shell commands
are rejected locally. The monitor password is a separate protected input and
must never appear in this document.

| Path | Variant | Presence | Type | Record |
| --- | --- | --- | --- | --- |
| `schema` | all | required | string | [Version](#version) |
| `enabled` | all | required | boolean | [Enablement](#enablement) |
| `node` | all | required | string | [Host](#host) |
| `host_address` | all | required | IPv4 string | [Host](#host) |
| `server` | all | required | closed object | [Server](#server) |
| `server.address` | all | required | IPv4 string | [Server](#server) |
| `server.port` | all | required | integer | [Server](#server) |
| `server.ups` | all | required | string | [Server](#server) |
| `server.username` | all | required | string | [Server](#server) |
| `on_battery_seconds` | all | required | integer | [Battery delay](#battery-delay) |
| `cleanup_timeout_seconds` | all | required | integer | [Cleanup allowance](#cleanup-allowance) |
| `cleanup_failure` | all | required | enum string | [Unconfirmed cleanup](#unconfirmed-cleanup) |
| `backup` | all | required | closed object | [Backup binding](#backup-binding) |
| `backup.runner_vmid` | all | required | integer | [Backup binding](#backup-binding) |
| `backup.runner_hostname` | all | required | string | [Backup binding](#backup-binding) |
| `backup.actor_uid` | all | required | integer | [Backup binding](#backup-binding) |
| `backup.actor` | all | required | string | [Backup binding](#backup-binding) |
| `backup.group` | all | required | string | [Backup binding](#backup-binding) |
| `backup.members` | all | required | integer list | [Backup binding](#backup-binding) |

### Version

`schema` must be exactly `homelab-host-ups-v1`. A different version is rejected
before target contact. The contract is implemented by `host_ups.validate`.

### Enablement

`enabled: true` selects NUT `MODE=netclient` and enables/starts the packaged
monitor. `false` selects `MODE=none` and disables/stops that monitor. Both retain
owned configuration, keys, preimages and evidence. Updates require stable mains
power and a valid server login, including disabling; they do not offer emergency
recovery from an inaccessible UPS server. Disabling does not turn off the UPS or
change NAS configuration.

### Host

`node` is the existing hostname, checked on the host before configuration or
shutdown. `host_address` is the SSH destination. The hostname is a 1–63 character
name beginning with an ASCII letter and containing only letters, digits, dot,
underscore or hyphen. Operator bootstrap additionally requires the node name to
start with a lowercase letter and contain only lowercase letters, digits and
hyphens. Addresses are canonical IPv4 strings; loopback, multicast, unspecified,
link-local and reserved addresses are refused. Server and host addresses must
differ. Changing either identity requires reviewing its actual SSH trust and
existing server permission; it is not a host migration operation.

### Server

`server` accepts only `address`, `port`, `ups` and `username`. Address restrictions
match `host_address`; `port` is 1–65535. `ups` is the server's published UPS name,
not a device path. `username` is an existing monitor account. Both use the name
format above. NUT connects to `ups@address:port`. The private password accepts
1–256 printable ASCII characters and is escaped for NUT configuration. Config
files are root-owned, readable by group `nut`, mode 0640. Authentication checks
use only USERNAME, PASSWORD, LOGIN and LOGOUT; the adapter does not change server
accounts, request primary privileges or send UPS power commands.

### Battery delay

`on_battery_seconds` is 30–1800 seconds. ONBATT starts one `upssched` timer;
ONLINE cancels it. Expiry rechecks the declared UPS status and cancels if it no
longer reports on-battery. Otherwise it signals the local secondary `upsmon`.
The packaged monitor's critical low-battery/FSD handling bypasses this delay.
The configured delay is not a battery-runtime estimate. After shutdown is
committed, restored mains does not reverse it.

### Cleanup allowance

`cleanup_timeout_seconds` is 30–300 seconds for the existing backup cancellation
and settlement check. Before Proxmox begins guest shutdown, the hook closes the
controller's boot-scoped capture gate and requests one nonblocking stop of the
existing backup timer and service. It verifies the full group's normal locks,
worker termination, file-view releases and service/scratch cleanup receipts.
Observation repeats within the deadline; cancellation does not. Existing
payloads, holds, PENDING markers and failures remain. No backup is marked passed.
The gate clears at the controller's next boot, not during ordinary CD.

### Unconfirmed cleanup

`cleanup_failure` must explicitly choose `continue-shutdown` or `hold-shutdown`.
The first records uncertainty and requests normal host shutdown after the
allowance, accepting possible unfinished backup cleanup to protect the remaining
battery budget. The second leaves the host up and records a held attempt; it
can exhaust the battery and requires a separately planned operator response.
Neither mode deletes a hold, repairs a backup, retries cancellation or claims
cleanup succeeded. If the evidence disk cannot accept new receipts, the hook
reports that limitation and still follows the selected shutdown policy. Any failed/uncertain configuration apply also preserves its
private preimages and stops automatic configuration retries.

### Backup binding

`backup` accepts exactly the six listed fields. `runner_vmid` is the existing
controller LXC ID, 100–999999999. `runner_hostname` and `actor` use the name format
above; `actor_uid` is 1–65533 and must resolve to that existing account. `group`
is its installed backup group name. The fixed unit is `homelab-backup-GROUP`.
`members` lists all group guest IDs, 1–64 unique values in the same ID range,
excluding the controller. The reader compares this set with the installed
schedule and inspects every member, including dependency-blocked members. It
does not infer a subset from currently active workers. Bindings must match the
source selected by ordinary backup CD before monitor activation.

## Effects, validation and limits

[First installation and maintenance](../operations/host-ups.md) explain separate
operator and CD authority. The implementation is
[host_ups.py](../../proxmox/bootstrap/host_ups.py),
[ups_configure.py](../../proxmox/bootstrap/ups_configure.py),
[ups_runtime.py](../../proxmox/bootstrap/ups_runtime.py) and
[ups_backup_cleanup.py](../../proxmox/bootstrap/ups_backup_cleanup.py).
[Contract/runtime tests](../../proxmox/bootstrap/tests/test_host_ups.py) cover
invalid inputs, cancellation, deadlines and both failure policies.
[Configuration tests](../../proxmox/bootstrap/tests/test_ups_configuration.py)
cover ownership, private preimages, exact transport and no-retry outcomes. Their
service and transport calls are fakes; the isolated package and reader fixtures
exercise Linux identities, locks and actual NUT behavior separately.

An invalid `cleanup_failure: guess` fails `host_ups.validate` with a `ValueError`
before any native operation. Correct it by choosing one of the documented
policies; do not bypass validation. A valid source file does not establish
credentials, shutdown timing, UPS endurance, NAS storage availability, BIOS
power-return behavior or successful application recovery after power loss.

[Documentation index](../README.md) · [Backup operations](../backup/operations.md)
