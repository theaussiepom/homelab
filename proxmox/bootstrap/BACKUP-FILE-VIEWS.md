# Set up restricted backup file views

[Bootstrap guide](README.md) · [Live backup contract](../../docs/reference/live-backup.md)

Bootstrap installs a dedicated forced command for temporary, selected-file ZFS
views. It does not take a backup, stop an application, enable the schedule or
alter guest mounts. Root installation is necessary because ordinary CD cannot
install host executables or root SSH authorization. Later captures use the
restricted capability through the existing controller.

## Prepare the existing host and runner

Use the framework's locked bootstrap tools and built `homelab-bootstrap-test:1`
image from [bootstrap setup](README.md). The host and runner must exist, their
trusted SSH addresses must already be allowed, and the deployment/backup queue
must be idle. Existing operator credentials need root access to install this
capability. The selected private GitHub repository and main-only backup
Environment must already exist; the current `gh` login needs secret-management
access. This procedure does not change firewall policy or create Environments.

From the reviewed framework checkout, supply the private operator inputs and
replace these synthetic addresses and names:

```sh
export HOMELAB_SSH_KEY=/absolute/private/operator-key
export HOMELAB_KNOWN_HOSTS=/absolute/private/pinned-known-hosts
BACKUP_SITE_REPOSITORY=example-owner/private-site
BACKUP_HOST_ADDRESS=192.0.2.10
BACKUP_RUNNER_ADDRESS=198.18.25.10
BACKUP_JOB_ENVIRONMENT=backup
BACKUP_ATTEMPT=/absolute/private/new-backup-bootstrap-attempt
proxmox/bootstrap/bootstrap backup-access \
  --repository "$BACKUP_SITE_REPOSITORY" --host "$BACKUP_HOST_ADDRESS" \
  --runner "$BACKUP_RUNNER_ADDRESS" --environment "$BACKUP_JOB_ENVIRONMENT" \
  --out "$BACKUP_ATTEMPT"
```

`BACKUP_ATTEMPT` must be a new private directory outside source. This command
performs the reviewed bootstrap once; it is not a dry run. A refused or
interrupted attempt remains evidence. Inspect its actual changes before a
corrective action; do not blindly rerun it or delete keys to make it pass.

## Ownership and restrictions

Bootstrap creates `/home/homelab-runner/.ssh/proxmox-host-backup` and its public
half only when both are absent. Existing pairs must match, retain their owner
and private permissions, and differ from the application key. Partial, linked
or changed identities are refused. The same private key is delivered as
`PROXMOX_BACKUP_SSH_KEY` only to each explicitly selected main-only backup
Environment. The runner trust path is
`/var/lib/homelab-inputs/backup-host-known_hosts`.

The host receives a root-owned public helper bundle beneath
`/usr/local/lib/homelab-backup-file-views/<source-hash>/applications` and launcher
`/usr/local/libexec/homelab-host-backup.py`. The SSH authorization uses `restrict`,
the exact runner source address, and the forced command
`/usr/bin/python3 -I -B /usr/local/libexec/homelab-host-backup.py`. It verifies the
bundle before import and accepts only `version` and `views`. There is no shell,
forwarding, arbitrary path, command, dataset or snapshot deletion input.
Conflicting authorization, helper bytes or retained bundles are preserved and
refused, not overwritten.

A view request names a fresh operation, an enrolled VMID and the hash of its
installed backup coverage. The host independently binds the protected running
unprivileged guest, current PVE configuration, mount namespace and protected
coverage. It derives exact file datasets, excludes native database/staging
volumes, and verifies read-only views in the owning guest namespace. Operation
evidence under `/var/lib/homelab-backup-host` prevents replay. Cleanup removes
only snapshots whose recorded GUID and generation property still match.

## Configure and verify

Select one `backup-file-views` context capability with this file-backed key and
pinned trust, then adopt `backup.job.capture.file_views: zfs` through protected
CD. Keep `backup.job.schedule.enabled: false` during qualification. See the
[complete configuration example](../../docs/examples/backup/README.md#live-file-capture)
and [credential placement](../../docs/backup/access.md#what-goes-where).

The bootstrap `version` response establishes the installed helper identity;
it creates no snapshot and does not qualify actual view visibility. Verify the
target's ordinary admitted controlled capture, encrypted readback and isolated
restore before enabling its schedule. Source tests use fake hosts; an isolated
database fixture is not proof that the target's dataset, format, key or mount is
correct. A later public helper change requires review of that root-owned bundle
and its installation; routine application CD retains the existing capability.
