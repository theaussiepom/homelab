# Configuration reference

All real settings go in the ignored `.local/` folder. The files under `config/` remain examples with no real private settings. JSON requires double quotes around names and text, commas between entries, and no trailing comma after the final entry.

## Hardware: `.local/hardware.json`

| Field | Meaning | Rule |
| --- | --- | --- |
| `machine_uuid` | The identifier of the intended computer. | Exact UUID from the intended target. |
| `disk_members` | The two new installation drives. | Exactly two different whole disks. |
| `protected_disks` | The original disk to preserve. | Exactly one, distinct from both new disks. |
| `disk_serial` | A drive's serial number. | Exact literal value; no wildcard patterns. |
| `disk_by_id` | Stable whole-drive alias. | Full `/dev/disk/by-id/…` path, without a partition suffix. |
| `disk_size_bytes` | Exact drive capacity. | An integer copied from the byte-count inventory. |
| `interface_names` | Physical MAC address to installed interface name. | Exactly one `mgmt0` and one `fast0`. |
| <a id="hardware-thunderbolt-devices"></a>`thunderbolt_devices` | Optional selected Thunderbolt adapters in `.local/hardware.json`. | List of zero to two entries; omitted defaults to `[]`, meaning no adapter authorization. Null, non-lists and more than two entries are refused. |
| <a id="hardware-thunderbolt-unique-id"></a>`thunderbolt_devices[].unique_id` | Required literal device identity in each entry. | String matching a lowercase UUID (`8-4-4-4-12` hexadecimal digits); no default, null or empty value. Unique across the list. |
| <a id="hardware-thunderbolt-mac"></a>`thunderbolt_devices[].mac` | Required Ethernet identity in each entry. | String of six lowercase hexadecimal octets separated by colons; no default, null or empty value. Unique across the list and must be a key in `interface_names`. |

Both serial and alias must identify the same unique disk during the installer boot. Its byte capacity must also match. A missing protected disk causes a refusal, even if the new disks match.

Each `thunderbolt_devices[]` entry contains exactly `unique_id` and `mac`;
unknown or missing keys are rejected. The complete [hardware example](../config/hardware.example.json)
uses an empty list, while the [hardware preparation guide](../README.md#2-collect-your-computers-details)
explains collecting the actual identities. These values are literal hardware
selections, not a discovery or wildcard permission. The launch validator checks
the list and its interface relationship before installation. During installer
boot and first boot, the helper verifies the selected host/device identities
before authorising those adapters; missing or ambiguous identities fail.
Changing this file does not reconfigure an already installed host.

For an invalid example, repeat one entry's MAC with a different UUID: validation
raises `Duplicate Thunderbolt identity or MAC`. Bind each selected adapter once
to its actual pinned physical NIC. An uppercase UUID or MAC also fails; use the
required lowercase literal format. Source validation does not prove the physical
adapter is present or authorisation succeeds. See [the validator](../src/thunderbolt.py)
and [launch checks](../src/launch.py) for the enforced refusal boundary.

## Site: `.local/site.json`

| Field | Meaning |
| --- | --- |
| `schema` | Leave `homelab-iso-site-v1` unchanged. |
| `fqdn` | Full hostname, with the domain you intend to use. |
| `mailto` | Notification email address. |
| `keyboard` | Proxmox keyboard identifier, for example `en-us`. |
| `country` | Two-letter lower-case country code, for example `au`. |
| `timezone` | Timezone name, for example `Australia/Brisbane`. |
| `management.address` | Proxmox management IPv4 address with network size, for example `192.0.2.10/24`. |
| `management.gateway` | Router address in the same subnet, different from the host. |
| `management.dns` | IPv4 DNS server address. |
| `management.vlan` | Management VLAN number, from 1 to 4094. |
| `storage.address` | Storage IPv4 address with network size, on a different subnet. |
| `storage.vlan` | Storage VLAN number. |
| `admin_vlans` | VLANs carried by the administration port; must include management. |
| `fast_vlans` | VLANs carried by the faster port; must include storage. |

This version uses tagged VLANs on both ports. It does not support an untagged-only management network. Management has the only default gateway. There is no automatic bond or link fallback.

```mermaid
flowchart TB
    A[Administration port: mgmt0] --> B[Bridge vmbr0]
    B --> C[Management VLAN: host address and gateway]
    B --> D[Other administration VLANs: guest attachments]
    E[Storage and applications port: fast0] --> F[Bridge vmbr1]
    F --> G[Storage VLAN: host address, no gateway]
    F --> H[Other selected VLANs: guest attachments]
```

The Proxmox installer initially identifies the administration network interface (NIC) from its MAC-based device property. The after-install hook replaces that initial configuration with the tagged bridges above, before normal networking starts. Cabling and the VLANs carried by the connected switch ports must match this configuration at first start.

## Credentials and preparation decision

- `.local/root-ssh.pub`: a single supported public SSH key. Never a private key.
- `.local/root-recovery-password.hash`: SHA512crypt password hash, created by `make password-hash`. Keep the actual password in your password manager.
- `.local/media-approval.json`: operator name and the fixed media-preparation scope. It does not grant the script permission to reboot or install a running server.
- `.local/usb.json`: the physical USB identity captured on the Mac with `make usb-inspect`. Never copy another person's device identity into it.

`make init` preserves existing local files. It does not populate your credentials, choose hardware, configure your switch, or infer an installation decision.
