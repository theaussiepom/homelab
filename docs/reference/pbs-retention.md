# PBS retention policy

[Reference index](README.md) · [Backup operations](../backup/operations.md#configure-server-maintenance) · [Backup destination](backup.md#operational-job)

`homelab-pbs-retention-v1` is the separate JSON document supplied to
`blueprints/backup_retention.py --policy`. It is not a field under site `backup`
and is not a guest-client capture schedule. The helper installs and reads back
one prune job and one datastore garbage-collection schedule. It does not run
either maintenance task or prove that snapshots can be restored.

## Fields and complete example

The policy is a closed object with exactly the seven required fields below.
There are no defaults, inheritance or per-guest overrides. Missing or unknown
keys, null and empty scalar values are rejected. Booleans are not integers.
Paths in this table are relative to the root of the `--policy` JSON document.

| Full policy path | Required type and accepted value | Effect |
| --- | --- | --- |
| <a id="policy-schema"></a>`schema` | String, exactly `homelab-pbs-retention-v1` | Selects this policy contract. |
| <a id="policy-schedule"></a>`schedule` | String `HH:MM`; two-digit 24-hour clock, `00:00`–`23:59` | Daily prune time on the PBS server clock. No general calendar expression is accepted. |
| <a id="policy-gc-schedule"></a>`gc-schedule` | String `Day HH:MM`; `Day` is exactly `Mon`, `Tue`, `Wed`, `Thu`, `Fri`, `Sat` or `Sun`, followed by one space and the same clock format | Weekly datastore garbage-collection time on the PBS server clock. |
| <a id="policy-max-depth"></a>`max-depth` | Integer, inclusive range 0–7 | Namespace depth passed to the prune job for the compiled destination namespace. It does not select a different datastore or namespace. |
| <a id="policy-keep-daily"></a>`keep-daily` | Integer greater than zero; no additional upper bound in this validator | Daily retention count passed to PBS. |
| <a id="policy-keep-weekly"></a>`keep-weekly` | Integer greater than zero; no additional upper bound in this validator | Weekly retention count passed to PBS. |
| <a id="policy-keep-monthly"></a>`keep-monthly` | Integer greater than zero; no additional upper bound in this validator | Monthly retention count passed to PBS. |

The complete [synthetic policy](../examples/backup/retention-policy.json) is a
source-check fixture, not a recommended retention policy for a real datastore:

<!-- example: pbs-retention-policy -->
```json
{
  "schema": "homelab-pbs-retention-v1",
  "schedule": "10:00",
  "gc-schedule": "Sun 12:00",
  "max-depth": 1,
  "keep-daily": 7,
  "keep-weekly": 4,
  "keep-monthly": 3
}
```

The compiled backup destination supplies datastore, namespace, endpoint and
expected datastore path. The policy cannot override them or embed a credential.
The helper derives the prune-job ID as `homelab-<datastore>-retention` and uses
the existing protected `PBS_API_TOKEN` through the backup setup binding.

## First installation and later runs

First prepare and verify the existing datastore and backup destination through
[backup setup](../backup/README.md). Review the proposed namespace depth and
retention preview against actual snapshots and recovery requirements before
installing deletion schedules. Preserve required known-good snapshots. Source
validation cannot decide whether these counts meet an installation's recovery
needs or capacity.

The helper accepts only a protected main push with the existing closed-bootstrap
custody and backup setup Environment. From that controller workflow, its inputs
are the selected `--stack`, `--site-root` and reviewed `--policy` file. Do not
set event variables in an interactive shell to imitate that authority.

If there is no conflicting job or schedule, the helper creates the prune job
and sets an absent GC schedule using the datastore configuration digest. It
then reads back both. An identical later run verifies them without rewriting
them. A different existing GC schedule, another prune job on that datastore,
a conflicting job ID/options, a disabled job or an existing legacy datastore
prune schedule is refused. Extra `keep-last`, `keep-hourly` or `keep-yearly`
options are not adopted.

Changing this policy is therefore not an automatic update procedure for an
existing different schedule. Stop on refusal and inspect the current PBS
configuration. A replacement/removal needs its own reviewed maintenance action
and prune preview; do not delete jobs or retained snapshots merely to make this
helper pass. Writes can precede a readback failure, so inspect both resources
and preserve evidence before deciding how to reconcile them. Installation of a
schedule is not evidence that a scheduled prune or GC run has completed.

## Invalid inputs and verification

| Invalid input or state | Refusal and correction |
| --- | --- |
| Missing field, an extra `datastore` field, or a different schema | `Use the closed PBS retention policy`; supply exactly the documented policy and select the destination through site backup configuration. |
| `keep-daily: 0`, `keep-weekly: true` or `max-depth: 8` | `Select positive retention counts and a literal namespace depth`; use integers within the documented domain. |
| `schedule: "24:00"` or `gc-schedule: "daily"` | `Select a daily prune time and one weekly garbage collection time`; use the literal accepted formats. |
| An existing different GC schedule | `Preserve an existing different garbage collection schedule`; inspect and separately review the change rather than retrying unchanged. |
| Conflicting prune-job inventory | `Preserve other or conflicting PBS prune jobs`; retain the existing job until its intended maintenance is reviewed. |

[Tests](../../blueprints/test_backup_retention.py) parse the actual policy example,
exercise its real validator and invalid variations, and use a fake PBS boundary
to check creation, repeat readback and conflicts. They do not install schedules
or run maintenance on PBS. The [implementation](../../blueprints/backup_retention.py)
is authoritative; follow [operational verification](../backup/operations.md)
for actual scheduled results and independent recovery evidence.
