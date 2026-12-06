# Install and maintain a host UPS client

Use this task to add an optional native NUT secondary to an existing Proxmox
host. Read the [complete field reference](../reference/host-ups.md) before choosing
a battery delay and cleanup-failure policy. The NAS must already expose the UPS,
permit the host address, and accept an existing monitor account. The network and
NAS must remain available long enough for backup cancellation. These are
prerequisites, not settings this adapter changes.

## Installation ownership

Ansible owns packages and configuration. Operator bootstrap installs Debian's
qualified `nut-client` package with service starts suppressed, an immutable
public helper bundle and a dedicated restricted SSH key. It never enables the
monitor or initiates shutdown. The operator supplies existing pinned root SSH
access only to bootstrap, not to the deployment runner.

The separate key permits only `version`, `plan` and `apply` on the fixed
configuration helper. It is restricted to the runner's source address, has no
forwarding or shell capability, and is delivered directly to the selected
main-only protected Environment as `PROXMOX_UPS_SSH_KEY`. This does not widen the
backup file-view or application SSH capabilities.

Bootstrap refuses a NUT server, another client version, changed helper files,
nondefault unowned NUT configuration, partial keys or changed SSH trust. It
adopts only untouched package defaults with an inactive monitor. An existing
owned installation must exactly match its recorded file hashes. Preserve any
failure and diagnose it; this interface provides no automatic adoption,
rollback, hold retirement or source-helper replacement.

From the reviewed framework checkout, select real private paths and addresses:

```sh
export HOMELAB_SSH_KEY=/private/operator-key
export HOMELAB_KNOWN_HOSTS=/private/pinned-hosts
proxmox/bootstrap/bootstrap ups-access \
  --repository example/private-site --host 198.18.25.10 \
  --runner 198.18.25.11 --node example-pve \
  --environment homelab-bootstrap --out /private/new-ups-attempt
```

These are synthetic inputs, not runnable against your estate. Use the existing
bootstrap tooling image and protected Environment preparation described in the
[bootstrap guide](../../proxmox/bootstrap/README.md). Bootstrap retains the
operator attempt and private authorization preimage. Its result proves only
installation of the bounded capability.

## Protected configuration

Keep a complete [UPS document](../../proxmox/bootstrap/examples/host-ups.yaml) in
the site repository. Deploy the updated ordinary backup controller and workers
first: their boot gate and `settled.json` failure receipts are needed by cleanup.
Supply the existing monitor password through protected `HOMELAB_UPS_PASSWORD`,
and the dedicated key and exact pinned known-host file through private inputs.
Do not store a password in public configuration or shell command arguments.

The protected main workflow must serialize with ordinary deployment, select the
reviewed framework revision and invoke its existing Ansible entry point:

```sh
ansible-playbook -i localhost, proxmox/bootstrap/ansible/ups.yml \
  -e @/private/ups-variables.json
```

The private variables file contains only absolute `ups_config`, `ups_key` and
`ups_known_hosts` paths. The deployment client validates source and SSH custody,
checks the installed helper's exact hash, obtains a plan, and submits that plan
once. Config changes require online mains and a successful monitor login. It
stops only the packaged monitor, atomically replaces its four owned files,
starts/enables the packaged unit when selected, and verifies those bytes and
service state. Preimages remain root-private. An unchanged apply checks service
state without restarting it. A lost response or incomplete attempt is held;
never blindly rerun it.

## Shutdown behavior

ONBATT starts the declared delay; ONLINE cancels it before commitment. A critical
NAS signal is handled immediately by the packaged NUT monitor. Its root shutdown
hook requests bounded backup cancellation before calling the ordinary host
shutdown command. Proxmox then uses its existing guest shutdown order and
allowances. There is no new systemd service, guest-stop loop or NAS shutdown
command. Normal CD does not trigger a backup or power event.

Successful workers use their existing completion path. Cancelled workers retain
failure and payload evidence, resume declared services, clean their disposable
scratch and write `settled.json` only after those steps succeed. The controller
reaps the worker before releasing its file view. The UPS hook requires both
controller and worker settlement evidence; otherwise it follows the explicitly
selected cleanup-failure policy. It does not wait indefinitely for a slow
upload, decrypt payloads or delete failed operation records.

## Verify each layer

Source tests prove input and failure handling. Disposable fixtures prove actual
Debian NUT ONLINE cancellation, sustained-battery expiry and critical bypass
without sending physical power commands. The guest reader uses actual Linux
files and processes. The runner reader uses actual users, locks and records,
with systemctl substituted because its container has no user service manager.
These fixtures are not a live cancellation drill.

After CD, verify the installed source/config identities, packaged monitor
unit and boot enablement, current `OL` status, monitor login, exact backup group
and cleanup-capable controller/worker sources. Read the hook's `check` action;
do not use `upsmon -c fsd`, a shutdown command or a backup cancellation as a
readiness probe. Keep credential values and NUT configuration text private.

A separately authorized physical test must establish actual backup cancellation,
service shutdown time, NAS/PBS and network availability, BIOS power return,
guest startup and application recovery. A shortened test timer establishes the
sequence, not usable battery endurance. Preserve failures and distinguish source,
package fixture, CD, live monitoring and physical recovery evidence.

[Field reference](../reference/host-ups.md) · [Documentation index](../README.md)
