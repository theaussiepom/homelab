# Prepare a physical Pi for ordinary CD

The [physical host contract](../reference/physical-hosts.md) supports a new
Raspberry Pi 4 with SSD storage. The Mac operator prepares verified media and
standard cloud-init configuration. First boot establishes management access;
ordinary protected CD installs and manages the selected applications.

## Prepare source and tools

Use clean framework, stack and site checkouts. Their immutable workflow
selections must point to the exact checked-out revisions. Follow the selected
[locked tool setup](../contributing/testing.md). Set `FRAMEWORK`, `STACK`, `SITE`
and `PYTHON` to those absolute paths. No legacy fleet checkout is required.

Declare the host, exact Ethernet MAC, tagged management network, local data
roots and intended app in site configuration. Keep the host disabled in the
generated workflow until first boot and any restored state are ready. The
switch must already carry the selected tagged VLANs. Neither source compilation
nor flashing changes the switch, gateway, EEPROM boot order or connected radio.

## Export and prepare without touching a disk

The following is a command template. Replace `pi-router` with the declared host
ID and choose private, unused output paths. The key's existing parent directory
must be owner-only. Preparation creates a fleet access key only if absent, and
never replaces a different existing key or public companion.

```sh
mkdir -m 700 "$HOME/pi-onboarding"
"$PYTHON" "$FRAMEWORK/blueprints/physical_settings.py" \
  --stack "$STACK" --site "$SITE" --target pi-router \
  --output "$HOME/pi-onboarding/settings.json"
"$PYTHON" "$FRAMEWORK/blueprints/physical_flash.py" prepare \
  --settings "$HOME/pi-onboarding/settings.json" \
  --bundle "$HOME/pi-onboarding/bundle" \
  --fleet-key "$HOME/.ssh/homelab-fleet"
```

Preparation selects the current official supported Lite ARM64 image and
verifies compressed and extracted bytes. It creates one private bundle with
the image, `user-data`, `network-config`, public `bootstrap.json`, pre-pinned
`known_hosts` and a hash manifest. The bundle contains this Pi's private host
key, so keep it private. The fleet private key is not copied onto media.
Failed preparation remains separate and cannot be flashed as a completed bundle.

Provide the fleet private key to the host's protected GitHub Environment as
`APPLICATION_SSH_KEY`, using a private input path. Provide the bundle's public
`bootstrap.json` as `PHYSICAL_BOOTSTRAP_JSON`. Existing runner files must match;
the common credential step binds them once and refuses implicit replacement.
Do not give a physical job a Proxmox token. No application credentials, Thread
dataset or migration files belong in the public bootstrap variable or Git.

## Write only at the released cutover

Install Raspberry Pi Imager at its standard macOS application path. Preserve
the old application's state and establish the exact external SSD before
authorizing erasure. The write command requires `--bundle`, `--device` and
`--confirm-erase-device`; both device arguments must name the same qualified
whole USB disk. There is deliberately no example disk number to copy blindly.

The operator refuses internal/virtual/read-only/partition/APFS/system disks,
checks disk identity twice, records the attempt and invokes Imager once with
verification enabled. It does not retry a failed or uncertain write. Preserve
the result, inspect the actual outcome and prepare a separately reviewed next
attempt if required. Successful media verification does not establish a boot.

## Bootstrap ends at management readiness

First boot creates the locked nonroot deployment user, fleet public access key,
unique host key, tagged management VLAN/default route, timezone and Python
readiness. Untagged Ethernet has neither IPv4 nor IPv6. No moving GitHub script,
application, NAS mount or second controller is started by bootstrap.

For restored OTBR, copy the final consistent original state to the declared SSD
data directory before application startup. Do not run a duplicate router or
commission a new dataset to satisfy the preflight. Then release the host from
the disabled selection through the normal protected source/CD process.

The infrastructure phase verifies the pinned key and public bootstrap receipt,
completed cloud-init, board, architecture, OS release, Ethernet MAC and SSD root.
It records machine and filesystem identity. Ansible owns subsequent packages,
additional VLAN profiles, scoped nftables controls, app configuration and
selected monitoring. Standard OS/Docker units handle boot.

Require terminal CD and cleanup success, then actual service and household
device verification. A later deployment must retain the same commissioned
machine and management identity. Managed-control rollback is not a disk or
radio-state restore. Preserve failed records and holds rather than clearing
them to bypass admission. Physical nightly backups need their own capture,
transfer and recovery acceptance; they are not installed by this initial API.

[Reference](../reference/physical-hosts.md) · [Ordinary deployment](../operations/deployment.md)
