# Verify and operate backups

[Backup setup](README.md) → [Configure and deploy](configure.md) → **Verify and operate**

Finish this procedure before relying on unattended backups. A successful deployment, a successful upload, a PBS verification task and a working application restore establish different things. Keep a dated result for each, with the source revision, snapshot identities and public key fingerprints; never include secrets.

## Observe the first backup

1. Let the installed schedule reach its first authorized window. Confirm the controller is available and the intended complete group participates. Do not bypass a failed-operation hold or invoke an old worker by hand.
2. Check the producer's completion record and the actual PBS task/snapshots. The expected members, namespaces, capture times and data manifest must agree. Check the selected policy: legacy groups require complete coordinated success; live capture closes each successful guest independently. A failed live member prevents its dependents from running, while unrelated completed recovery sets remain usable.
3. Check that any paused applications resumed and real service checks pass. Database exports and file captures must be associated with the intended recovery generation.
4. Confirm that every required encrypted snapshot contains its recovery-wrapped client key and that the configured public-key identity is the intended one. The producer downloads `rsa-encrypted.key` using the client key to verify the signed snapshot manifest, checks its RSA-4096 envelope size, and records the envelope digest and selected recovery public-key fingerprint. This proves the envelope was read back; only the independent private-key recovery test below proves it can recover the client key.
5. Record actual runtime and datastore/staging growth. Adjust declared bounds or timing through reviewed configuration if measured usage requires it; do not disable checks to accommodate unexplained growth.

No backup completion record can establish that a stopped scheduler will run tomorrow. [Missing-backup monitoring](#notifications-and-missing-backups) is a separate requirement.

### Find the schedule and completion records

Use the existing CD account on the deployment controller, with read access to its protected state. Substitute your `backup.job.name` for `example-recovery` below. These commands inspect the timer; they do not start a backup:

```bash
export XDG_RUNTIME_DIR="/run/user/$(id -u)"
export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"
systemctl --user show homelab-backup-example-recovery.timer \
  --property=ActiveState --property=NextElapseUSecRealtime
systemctl --user show homelab-backup-example-recovery.service \
  --property=Result --property=ExecMainStatus
```

With `schedule.enabled: true`, expect an active timer with a next scheduled time. With `false`, expect an inactive, disabled timer; controlled qualification does not prove future scheduled execution. After a run, the service must report `Result=success` and `ExecMainStatus=0`; before its first run these values are not backup evidence. Inspect the corresponding generation below as well.

| Location | What to verify |
| --- | --- |
| Controller `<state_root>/backup-controller/schedules/homelab-backup-<job-name>.json` | Account-owned private group membership and schedule match the reviewed configuration. This is not a credential file. |
| CD account home, `.config/systemd/user/homelab-backup-<job-name>.service` and `.timer` | The one user-scope alarm matches the selected source and schedule. Use the existing CD account and its persistent user manager; do not enable a root/system-scope namesake. |
| Controller `<state_root>/backup-controller/framework/<source-hash>/proxmox/` | Complete account-owned public source is verified before use and preserved independently of a runner checkout. It is not root-immutable. |
| Controller `<state_root>/backup-controller/installations/<job-name>/<identity>/complete.json` | Successful early schedule installation, binding expected coverage and the selected source. Failed or interrupted installation remains held for explicit recovery. |
| Each guest `<state_root>/<vmid>/ordinary-complete.json` and its immutable `pbs-agent` phase payload | Genuine guest readiness: the worker configuration and exact private inputs were installed and checked by that completed deployment. Nightly capture compares every member with the current schedule. |
| Historical `<state_root>/backup-activation/<job-name>/<identity>/` | Retained old group-activation evidence. Success is not new readiness; failure or interruption remains a refusal. Do not edit or remove it. |
| Controller `<state_root>/backup-groups/<generation>/started.json` | The attempted group and ordinary deployment receipt digests. The generation is a 32-character hexadecimal identifier. For a group spanning state roots, use the lexicographically first configured state root. |
| Same directory, `complete.json` and `recovery-set.json` | Whole-run result. Legacy recovery sets contain snapshot coordinates; live results contain per-member outcomes. `restore_verified: false` is intentional until a separate restore drill. |
| Live controller `<generation>/<member>/complete.json`, `closed.json`, `recovery-set.json` | This guest completed readback and released its own hold. Its version-2 recovery set contains this guest and its successful database dependencies. Another guest's failure does not invalidate these records. |
| Same directory, `failed.json` | The run failed; retain it and any holds. A successful member is not whole-group success. |
| Controller `backup-groups/<group>-latest-failure.json` and guest `.homelab-backup/latest-failure.json` | The most recent failure's generation, stage, exception type and safe reason. A subsequent failure replaces this detailed record. |
| Each guest `<staging-volume-path>/.homelab-backup/<generation>/complete.json` | `status: uploaded`, matching generation, `archive_readback_verified: true`, the recovery public fingerprint and envelope digest. |
| Same guest directory, `manifest.json` | Digests and sizes for the complete uploaded recovery payload. This is private operational metadata. |

Choose the generation belonging to the observed run; do not select a directory merely because it has the newest modification time. From the controller, use the following read-only check after replacing the synthetic values. `PBS_MEMBER` selects a live guest; it is unused by the legacy group format. It prints only the group identifier and snapshot coordinates needed for the restore procedure:

```bash
PBS_STATE_ROOT=/var/lib/example-deployment-state
PBS_GENERATION=0123456789abcdef0123456789abcdef
PBS_MEMBER=guest-610
python3 - "$PBS_STATE_ROOT" "$PBS_GENERATION" "$PBS_MEMBER" <<'PYCODE'
import hashlib, json, pathlib, re, sys
assert re.fullmatch('[0-9a-f]{32}', sys.argv[2])
operation = pathlib.Path(sys.argv[1]) / 'backup-groups' / sys.argv[2]
aggregate = json.loads((operation / 'recovery-set.json').read_text())
if aggregate['schema'] == 'homelab-pbs-recovery-results-v1':
    member = sys.argv[3]
    assert re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', member)
    result = aggregate['results'][member]
    assert result['status'] == 'passed', 'This member did not complete'
    evidence = operation / member
    assert (evidence / 'closed.json').is_file(), 'Member hold was not closed'
    assert not (evidence / 'failed.json').exists(), 'This member failed'
    complete = json.loads((evidence / 'complete.json').read_text())
    assert complete == result
else:
    assert not (operation / 'failed.json').exists(), 'This legacy group failed'
    evidence = operation
    complete = json.loads((evidence / 'complete.json').read_text())
raw = (evidence / 'recovery-set.json').read_bytes()
group = json.loads(raw)
assert complete['status'] == 'passed'
assert complete['generation'] == group['generation'] == sys.argv[2]
assert complete['recovery_set_sha256'] == hashlib.sha256(raw).hexdigest()
assert group['members'], 'No completed group members'
print('Completed generation:', group['generation'])
for member, row in sorted(group['members'].items()):
    print(member, row['server'], row['port'], row['datastore'], row['namespace'], row['snapshot'])
PYCODE
```

Preserve the verified `evidence/recovery-set.json` from the selected directory in the protected rehearsal record. For live capture, this is the per-member set, not the aggregate results file. During restoration, compare the downloaded `group.json` byte-for-byte with it and compare the downloaded `data-manifest.json` digest with that member's `data_manifest_sha256` in the group. This binds the restored artifacts to the observed group rather than trusting an arbitrary timestamp.

For live captures, also check the [live capture limits and pairing rules](../reference/live-backup.md#execution-recovery-and-failures). File-only recovery cannot restore Node-RED memory context or other unsaved process state. Qualify read-only views and native exports while services remain running; only the explicitly permitted CloudBeaver local capture may pause. Keep the schedule disabled during cutover and enable it through CD after controlled readback and isolated restore succeed.

In PBS, select **Datastore → your datastore → Content**, select each recorded namespace and expand its `host/<backup-id>` group. Its exact UTC snapshot must exist. In the corresponding task history, confirm the backup task finished successfully. Later server verification has a separate task/result; it does not decrypt the data or test application behavior.

### Verify the client access boundary

On the trusted PBS console, obtain the client's non-secret `auth_id` and namespace from its deployed coverage or protected ownership record. Run these read-only commands as the PBS administrator, replacing the synthetic token identity and namespace with the real values:

```bash
PBS_CLIENT_ID='hl-0123456789abcdef0123456789abcdef@pbs!backup'
PBS_CLIENT_PATH='/datastore/recovery/guests/guest-610'
proxmox-backup-manager user permissions "$PBS_CLIENT_ID" --path "$PBS_CLIENT_PATH"
proxmox-backup-manager user permissions "$PBS_CLIENT_ID" --path /
proxmox-backup-manager user permissions "$PBS_CLIENT_ID" --path /datastore/recovery
```

The namespace must have the intended `DatastoreBackup` role's effective backup permissions. Root and datastore-parent paths must have no effective privileges. Repeat the path check for a different existing client namespace: it must have no privileges there either. Inspect both user and token grants in **Configuration → Access Control → Permissions**, including inherited permissions. Do not test pruning or administrative writes to prove their denial. [PBS user/token permission checks](https://pbs.proxmox.com/docs/proxmox-backup-manager/man1.html) and [role meanings](https://pbs.proxmox.com/docs/user-management.html#access-control) are authoritative for the installed release.

The successful encrypted upload and own-namespace readback then demonstrate that the issued secret actually authenticates with that scope. A permissions listing alone does not validate the saved token value. If the effective scope is broader, stop activation and correct the reviewed configuration/ownership; do not declare the boundary proven from role labels alone.

## Prove recovery

Use a fresh isolated restore destination, not a production guest's data directory. Follow [recovery-key rehearsal](recovery-key.md#rehearse-recovery) with a private key exported from an independent store. Make the original guest/client key unavailable to the recovery process so the test really exercises the recovery route.

Verify representative configuration and durable files against expected hashes/metadata. For databases, restore the native export into a compatible isolated database instance and test the expected objects and data. For app state tied to a database, test the matching generation together. Do not connect restored automation/device services to production integrations as an accidental part of the test.

Record what worked, what was deliberately isolated, and what remains untested. PBS server verification checks stored backup integrity; it cannot replace a client-side decryption test or prove application consistency. A recovery private key also cannot authenticate to PBS, so verify the independent access procedure.

## Configure server maintenance

After the first datastore exists, configure its maintenance in PBS under the chosen site's server-management ownership. Use the PBS UI below for the initial operator-owned setup; if the deployment repository already manages these jobs declaratively, update that source instead of creating a second writer. Do not assume the guest backup schedule creates these jobs.

| Job | Setup and verification |
| --- | --- |
| Verification | In PBS, select the datastore and its verification-job page. Add a schedule covering new snapshots and periodic re-verification. Run the first task and confirm its final result. |
| Retention/pruning | Add a prune job for the intended datastore/namespace and choose the keep policy. Review the prune preview against real snapshots before enabling deletion. |
| Garbage collection | Configure the datastore's GC schedule and observe its result and remaining free space. Pruning alone does not immediately reclaim all unreferenced data. |

Choose times that fit measured backup/verification runtime and storage load. Retention must meet your recovery objectives and available capacity; there is no universal safe count. Preserve required known-good snapshots before destructive retention changes. See [PBS maintenance behavior](https://pbs.proxmox.com/docs/maintenance.html) for scheduling, verification and garbage-collection grace periods.

Sites that schedule pruning through CD can call `blueprints/backup_retention.py` with `--stack`, `--site-root` and `--policy` from a protected main push using the existing backup setup Environment. Use the [complete retention-policy contract and synthetic example](../reference/pbs-retention.md) for exact fields, types, clock formats, depth/count limits and refusal behavior. Preview the selected namespace and retention counts in PBS first. The command installs and reads back schedules on the compiled backup destination; it runs neither maintenance task. Identical later runs verify the existing settings. Different existing jobs or schedules require separately reviewed maintenance; editing the policy does not authorise their replacement.

These tasks do not make the server maintenance-free. Assign responsibility for OS updates, hardware/storage health, capacity review and periodic recovery drills.

## Notifications and missing backups

1. In PBS **Configuration → Notifications**, configure a destination you will actually receive, such as an SMTP relay, and the matcher rules that route relevant failures to it.
2. Send its supported test notification and confirm receipt outside PBS. Entering an email address during installation alone does not prove delivery.
3. Monitor producer failures as well as PBS tasks. A client that cannot reach PBS, or a stopped controller, may create no failed PBS task to notify about.
4. Add an external freshness check for the expected last successful recovery generation per group/member. Set the threshold from schedule, jitter, maximum normal duration and your tolerance for missed backups. Test the alert using an isolated fixture or monitoring test—not by silently interrupting production backups.
5. Alert on datastore/staging capacity and credential expiry. Document who responds and where the recovery instructions are stored.

The notification destination should remain usable if the services being protected fail. [PBS notification setup](https://pbs.proxmox.com/docs/notifications.html) explains targets and matchers; your monitoring implementation owns the absence/freshness alarm.

## Full-guest protection

When your recovery policy requires full PVE guest images, establish the native PVE-to-PBS tier separately:

1. Create a separate PBS user/token and namespace for the PVE writer, scoped to its backup destination. Do not reuse the CD administrator token or a guest's token.
2. In your deployment repository's PVE storage/job configuration, select the actual PBS server, fingerprint, datastore and namespace, the PVE writer token, a stable storage encryption key and the verified recovery public key.
3. Configure a native backup job for the intended VMIDs and included managed volumes. Preserve the guest/volume selection from source; bind/device-mounted paths are not automatically covered by managed-volume flags.
4. Deploy through the owner of those PVE resources. For installations where those resources are operator-owned, the native PVE **Datacenter → Storage** PBS entry and **Datacenter → Backup** job perform the corresponding setup. Do not edit CD-owned resources in the UI.
5. Verify an encrypted full-guest backup and restore it into an isolated target. Confirm the included volumes and recover its key independently before relying on this tier.

Use the [native PVE backup documentation](https://pve.proxmox.com/pve-docs/chapter-vzdump.html) for its supported storage and job options. PVE storage encryption keys have a different ownership boundary from per-guest client keys: do not repeatedly select automatic key generation during storage updates. This tier may include client-key files inside the image, so it also needs encryption and independent recovery custody.

## Ready for unattended operation

Complete this checklist with actual observations:

- [ ] PBS and its backup mount survive a planned normal restart with the expected identity and capacity.
- [ ] Direct management/recovery access works independently of the protected DNS, proxy and SSO services.
- [ ] The [management token](access.md#what-goes-where) is used only by protected setup, enrollment and any approved maintenance scheduling. Guest tokens cannot access other guests or administer PBS.
- [ ] Recovery PEM copies and their passphrase are available outside the protected estate, and an exported copy has been tested.
- [ ] All intended guests/apps/volumes are covered; exclusions are explicit and database exports are coherent.
- [ ] The first complete backup succeeded, with the expected encryption and recoverable key copy.
- [ ] Isolated file/database recovery succeeded using independently held recovery material.
- [ ] A later CD preserved keys, identities and history, and the following scheduled backup succeeded.
- [ ] Server verification, retention preview and GC were checked and their schedules established.
- [ ] Failure notifications and missing-backup alerts were received and their response owner is known.
- [ ] Capacity, update and recovery-drill responsibilities are assigned.
- [ ] Full-guest backup/restore was tested if required by the recovery policy.
- [ ] An independent data replica was tested if recovery must survive loss of the PBS storage/site.

If a required box is unchecked, identify that limit explicitly. Do not describe the installation as recoverable merely because CD or a PBS task is green.

## Later changes and failures

### Rehearse an amended guide from a clean setup

When a setup instruction fails, stop at that step and correct the guide before continuing the rehearsal. Record the cause, the corrected instruction and its expected result. Choose a clean rehearsal at the boundary changed by that instruction.

For a **server or storage installation change**, repeat the affected installation sequence on an authorised isolated disposable server/storage setup. A later client-enrollment rehearsal against an existing server does not prove a fresh server installation.

For a **client-enrollment change**, explicitly inventoried and independently verified PBS/datastore, controller/toolchain, repository, recovery-key/custody and management-credential prerequisites may remain in place. Record their identities, readiness evidence and the fact that they are retained prerequisites. A second PBS server, controller or repository is not required solely to rehearse this client lifecycle. Preserve existing application data and ordinary deployment receipts; a clean backup enrollment does not require recreating the application.

Start that client lifecycle without silently adopting prior enrollment, activation or failed-operation state. Use new enrollment objects or reset only explicitly inventoried disposable test objects with authority. Prove first CD, a backup, repeated CD preserving the same identities and keys, a subsequent backup, then independent isolated file and database restores where applicable. Restore into the reviewed isolated destination, never over production application data. The retained foundation must be distinguished from installation steps actually replayed.

Keep a manifest of exactly which test objects were created: server or datastore, namespaces, API users/tokens, client keys, test guests and test snapshots. Reset only those disposable objects after preserving the rehearsal results. Never use a blanket cleanup against a production datastore, revoke an existing deployment token, delete recovery keys, or remove failed-operation records merely to obtain a clean run. If an object proposed for reset is shared or its ownership is uncertain, leave it intact and use a fresh isolated test object instead.

The successful rehearsal must not rely on undocumented or unverified credentials, accounts, configuration files or manual fixes left behind by the failed pass. Explicitly verified retained prerequisites are different from such leftovers. Retain the corrected guide and its tests; resetting the test environment does not mean reverting those corrections.

Maintain guest coverage and schedules through reviewed site configuration. Keep the existing client keys and stable namespace/backup IDs. Removing a guest from a CD run is not retirement of its backups. Loss of a token secret, a foreign owner or a failed-operation record needs its specific recovery procedure, not generic cleanup.

If a backup fails, establish the failed phase and whether capture, pause, upload or resume already occurred. Preserve the record and restore service continuity through the authorized operation. Retry only after the cause and the supported retry boundary are understood. Consult [backup failure semantics](../reference/backup.md#coordinated-execution-and-failure-behavior) and [framework troubleshooting](../operations/troubleshooting.md).

A failed worker removes its own temporary readback and any empty capture
directory once its commands have stopped. The worker keeps captured data,
pending markers and per-attempt receipts. An unexpected staging tree stays in
place for review. The rolling failure record reports the cleanup outcome.

For a live readback failure, check the guest's private `readback-1.json` and,
if present, `readback-2.json` in the failed generation. Compare the `staged` and
`restored` results separately. A matching second read can finish the same
generation while retaining the first failure receipt. If both reads fail and
the controller records `quarantine.json` for that member, use the current
group's `recovery-set.json` to see which guests continued and which dependents
were skipped. The original hold and pending marker remain in place until a
separately authorized recovery. See the [live readback and quarantine contract](../reference/live-backup.md#execution-recovery-and-failures).

For server or storage loss, recover the existing datastore and access configuration before resuming writers. Private keys recover encryption, not missing data; offsite replication is what covers loss of all local backup media.


## Capture one live MariaDB member

Use the existing CD account and the installed, hash-qualified controller from the selected deployment. `backup_controller.py --group <installed-schedule.json> --member <backup-id>` captures one declared member. Resolve both paths from the installed service and its selected source bundle; do not copy the schedule, invent another group or run a detached dump. The normal user identity, installed-source, timer, deployment-receipt, secret, route, capacity and hold checks still apply. The timer must satisfy normal admission and must not overlap another capture.

This selection is supported only when that member has live MariaDB producers and no permitted service pauses. It locks and launches only that member, using the ordinary worker, fresh generation, encrypted PBS upload and exact readback. It does not launch the other group members. Its recovery-set manifest lists only the selected database member; it is not a complete application or full-group recovery point. Without `--member`, ordinary scheduled group behaviour remains unchanged, including any explicitly permitted application pauses.

Inspect the resulting member, snapshot, completed capture, readback and closure records before reporting success. To qualify restoration, follow [prove recovery](#prove-recovery) with independently stored recovery material, restore the exported SQL to an isolated compatible MariaDB server, and verify required schemas, views/routines/events/triggers, binary data, users/grants and authentication plugins. Never import `system.sql` into the production server or log its credential material. Record database restore separately from application recovery: consumers may also need matching files and independent keys.


MariaDB system restore needs a temporary recovery administrator whose name is absent from the export. Grant that account the required administrative/grant rights only on the isolated recovery server and use it for the import. Include any required `PROXY ... WITH GRANT OPTION` permissions explicitly; `ALL PRIVILEGES` does not include them. The exported system statements replace source accounts, including `root`; importing them as an account they replace can revoke that session's privileges partway through. Import `plugins.sql`, then `system.sql`, then `applications.sql`, with strict error checking and without `--force`. Confirm plugin names/libraries against `metadata.json`, test restored authentication/permissions, then remove the temporary recovery administrator after a restored administrator works. This is isolated recovery setup, never a production-account change.
