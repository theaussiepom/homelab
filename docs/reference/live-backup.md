# Live application backups

[Backup reference](backup.md) · [Backup setup](../backup/configure.md)

In `homelab-components-v1`, `backup.job.capture.file_views: zfs` selects live
capture for the enrolled group. The application profile describes its supported
method at `app_profiles.<id>.backup.live_capture`. Native PostgreSQL, MariaDB and
InfluxDB exports keep their existing database contracts. The file method reads
only declared recovery paths, using temporary read-only snapshots of their
owning ZFS filesystems. It does not archive full guests or raw database volumes.

Omitting `file_views` retains the existing explicitly authorised pause-based
contract. Merely adding a profile's capability does not switch an existing site.
Selecting live capture requires every included application to have a supported
method or native database producer. CloudBeaver is the only permitted explicit
pause exception; it resumes after its own local capture, before waiting for the
coordinator, uploading, reading back or waiting on another guest. There is no
stop, suspend or freeze fallback for a live method.

## Job selection and host capability

All objects below reject unknown keys, null and empty scalar values. Required
fields have no default; these settings are not inherited from a guest profile.

| Path | Presence/type | Effect |
| --- | --- | --- |
| <a id="file-views"></a>`backup.job.capture.file_views` | Optional enum, only `zfs` | Selects live capture. Omitted retains the legacy coordinated window. Requires all selected file paths to have verified owning ZFS datasets. |
| <a id="capability-type"></a>`contexts.<id>.capabilities.<name>.type` | Required enum `backup-file-views` for this capability | Exactly one such capability must exist in each enrolled guest's context. Other context capability types have their own contracts. |
| <a id="capability-key"></a>`contexts.<id>.capabilities.<name>.ssh_private_key` | Required secret-source identifier | References a file-backed dedicated host key. Must differ from the application's SSH source and actual key identity. No private bytes in authored configuration. |
| <a id="capability-trust"></a>`contexts.<id>.capabilities.<name>.known_hosts` | Required canonical absolute path | Selects existing pinned SSH host trust. Compilation validates the path, not its contents or reachability. |

See [context fields](contexts.md#context-capabilities) and
[restricted host bootstrap](../../proxmox/bootstrap/BACKUP-FILE-VIEWS.md).
The controller uses this key; it is not copied into application guests. The
shared Configure backups job alone receives `PROXMOX_BACKUP_SSH_KEY` from its
protected Environment. A guest worker receives only the selected snapshot paths
and identities over the existing admitted backup protocol.

[`backup.job.schedule.enabled`](backup.md#backup-job-schedule-enabled) defaults
to `true`. Use `false` while qualifying live capture: CD preserves the timer's
disabled, inactive state, and ordinary admitted controlled captures remain
available. This is a gap in scheduled backups, not a replacement recovery point.

## Application capture properties

The paths in this table are relative to
`app_profiles.<id>.backup.live_capture`. The containing profile still declares
every storage role's inclusion or exclusion under the
[application recovery contract](backup.md#application-recovery-declarations).
An application instance cannot replace this closed method with an authored shell
command. The profile's method is copied into coverage only when the site selects
live file views.

| Path | Presence/type | Constraints and effect |
| --- | --- | --- |
| <a id="method"></a>`method` | Required string enum | `files`, `sqlite`, `sqlcipher`, `leveldb` or `mosquitto`; behaviours below. |
| <a id="databases"></a>`databases` | Required list for `sqlite`, `sqlcipher`, `leveldb`; forbidden otherwise | 1–32 unique storage/path pairs. Order selects export order; it does not establish a cross-database transaction. |
| <a id="database-storage"></a>`databases[].storage` | Required storage-role identifier | Must name an included directory role in this profile whose capture is not `database-export`. Raw native database storage is refused. |
| <a id="database-path"></a>`databases[].path` | Required relative string | 1–1024 characters, canonical descendant with no empty, `.` or `..` segments, absolute prefix or control characters. Names a file for SQLite/cipher or a directory for LevelDB. |
| <a id="database-when"></a>`databases[].when` | Optional enum, only `local-recorder` on Home Assistant | Export that file when no MariaDB relation is declared. With a declared MariaDB relation, exclude the old local file and its WAL/SHM/journal instead. Omitted always selects the database. This uses declared configuration, not a runtime guess. |
| <a id="key-file"></a>`key_file` | Required only for `sqlcipher` | Exactly `pegaprox-db-key`. Resolves to the unique included managed runtime file beneath `/opt/homelab-app/runtime/`, including an instance subdirectory. The database and key are captured from the same snapshot set. |
| <a id="database-files"></a>`database_files` | Required for Bitwarden or Authentik with `files`; forbidden for other adapters/methods | Exactly `bitwarden-attachments` or `authentik-files`, respectively. Requires included `data`; Authentik also requires included `media`. See pairing below. |
| <a id="excluded-paths"></a>`excluded_paths` | Optional list, default `[]` | Up to 64 unique storage/path pairs. Each must belong to an included non-native-database role and cannot contain a required database. |
| <a id="excluded-storage"></a>`excluded_paths[].storage` | Required role identifier | Same directory-role reference rules as `databases[].storage`. |
| <a id="excluded-path"></a>`excluded_paths[].path` | Required relative string | Same literal descendant rules as `databases[].path`. Excludes this path from the selected file archive. |
| <a id="excluded-reason"></a>`excluded_paths[].reason` | Required enum | `transient` or `rebuildable`; no unclassified exclusion. |

| Method | What capture does | Limits |
| --- | --- | --- |
| `files` | Archives declared files from the read-only view at their original recovery paths. | Does not recover in-memory state or guarantee application consistency by itself. |
| `sqlite` | Copies the file and captured WAL/SHM/journal into private scratch; uses SQLite's backup API and integrity check; seals one DELETE-journal output. | Never opens the live database or ignores its captured WAL. Missing, corrupt, locked, oversized or expired copies fail. |
| `sqlcipher` | Uses PegaProx's installed immutable image and native connector against private copies, retaining encryption and the matching runtime key. | PegaProx only. No plaintext fallback, key generation, server startup or migration. Wrong keys and cipher-integrity failures refuse capture. |
| `leveldb` | Uses Scrypted's installed native Level library to copy binary records from a private directory and independently compare the logical result. | Scrypted only. No server/plugin startup, camera access or traversal of excluded recordings. At most one million records, plus the job's byte/time limits. |
| `mosquitto` | Sends one SIGUSR1 to the exact owned broker and requires a fresh atomically replaced persistence file within 30 seconds before the snapshot. | MQTT adapter only, included config/data, supported local persistence config and unchanged running container. No signal retry or service restart. |

Cipher and Level helpers have no network, capabilities, production mounts or
writable root filesystem. They receive only disposable copies and read-only
public helper source. Cleanup settles the exact operation-owned container ID
before removing its scratch; an unknown identity is preserved as a failure.

## Database and file pairing

The compiler derives backup dependencies from the actual database relations.
Bitwarden attachment references come from the captured MariaDB transactional
dump. Authentik local media/report references come from the captured PostgreSQL
dump. These are the exported bytes, not later queries against the live database.
The file-owning guest waits for its database backup's successful readback.

Every referenced file must exist in its selected read-only view and have both
modification and change timestamps no later than the start of that database
export. Bitwarden also checks the captured attachment size and validated state.
Deleted, replaced, incomplete or concurrently changed required files fail that
pair. New unreferenced files do not make an older database reference incomplete.
Authored remote Authentik URLs are classified as external and never fetched or
claimed as backed up; supported local theme variants and completed report files
are included. Runtime checks bind the running app's database, local-store
settings and actual mounts without retaining private environment values.

Database and file producers must be separate guests on the same declared PVE
host, sharing its clock. Same-guest pairs are refused because their file view
would precede the database export. This conservative reference check is not a
distributed transaction, and does not prove decryption, login or complete app
recovery. Perform those checks in an isolated restore.

## Execution, recovery and failures

At most two members perform expensive backup work concurrently. Each guest
captures, uploads, reads back and closes its own operation. Failed prerequisites
skip only dependent members; unrelated successes keep their recovery points and
close their own holds. The group's final result reports failures honestly.
The duration bound covers total declared work and the longest dependency chain;
it is an upper bound, not a prediction of nightly duration.

The worker compares the restored and staged files independently against the
sealed manifest. Each readback receipt identifies the snapshot, the command
result and any missing, extra or changed files on either side. It stores
relative paths, lengths and hashes in private staging before removing scratch.
If the staged files match and the first restore exits unsuccessfully or returns
a different file manifest, the worker may read the **same** encrypted snapshot
once more. It must first release the owned readback directory and have space
for another read. The retry shares the existing upload and readback time
budget. Capture, export and upload each run at most once for that generation.

If the second read fails verification, the controller can quarantine that
member after the worker confirms cleanup and resumed services, the worker
exits successfully from its failure-reporting path, and host file-view release
is confirmed. The failed generation, staged export, PBS snapshot and both
custody markers are retained. Later schedules skip that member and its
dependents and continue independent backups. The group still reports an
incomplete result. An unrecognized hold, a lost connection or uncertain
cleanup still requires operator review.

Read-only views are created atomically from only the selected owning datasets
within one ZFS pool. Exact snapshot names, generation property and GUIDs bind
cleanup. Existing names, changed identities or uncertain creation are preserved;
there is no recursive destroy or automatic mutation retry. Loss of the lease
triggers bounded cleanup of owned views. File archives retain guest paths,
numeric ownership, ACLs, xattrs and unchanged symbolic-link targets.

Version-2 recovery manifests describe each member and its required dependency
snapshots and data manifests. They explicitly do not claim a shared paused
window or distributed transaction. Source checks, encrypted archive readback,
independent-key recovery and application restore remain separate evidence.
Memory-only Node-RED context and other unsaved process state are not files and
are not captured. Excluded query history, logs and external recordings are not
recovery inputs merely because they share a filesystem snapshot.

## First installation and later deployments

Install the restricted [host capability](../../proxmox/bootstrap/BACKUP-FILE-VIEWS.md)
through operator bootstrap, then deploy matching framework/library/site source
through protected CD. Ordinary deployment credentials cannot install a root
forced command. This is a concrete bootstrap privilege boundary, not permission
for routine manual app changes. First qualification must check that owning
guests can read the actual ZFS snapshot views, then controlled capture/readback
and isolated restores before enabling the nightly schedule.

Later CD preserves timer policy, enrolled keys, namespaces, source records and
application state. Changing capture policy updates backup tooling; it does not
request app recreation or image changes. A bootstrap-owned helper change needs
its own reviewed root-capability update; ordinary CD cannot overwrite it.
Failed live qualification leaves the schedule disabled if that is the declared
policy; there is no automatic fallback to pausing household services.

## Examples and verification

The complete [live example](../examples/backup/README.md#live-file-capture)
supplies a compatible library, context capability, site and catalog. Its
synthetic addresses, absent private files and public fixture key are for offline
compilation only. `component.backup-live-capture` reports unsupported profile
fields/methods; `component.backup-file-view-capability` reports missing or
ambiguous host access. Correct the declaration and inspect the new packet;
neither error permits bypassing live admission or changing protected data.

Direct contract tests cover all methods and invalid paths. Worker/host protocol
tests substitute PVE/PBS/native operations and exercise cleanup and disconnects.
The native SQLite, SQLCipher, LevelDB, MariaDB, PostgreSQL and MQTT fixtures use
invented disposable state; they do not establish deployed guest compatibility,
radio recovery or whole-application disaster recovery.
