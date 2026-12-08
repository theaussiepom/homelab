"""Per-guest custody: locks, immutable phase receipts and durable failure holds."""

from contextlib import ExitStack
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import component_generation
import component_current
import component_target as target
from custody_records import no_markers, read_existing
from component_payload import AppPayload, BINDING_SCHEMA
from private_io import (
    require,
    regular,
    private_directory,
    write_new,
    encoded,
    sha,
    replace_receipt,
    sync,
)

HOLDS = {
    "HOLD.json",
    "ROLLOUT-HOLD.json",
    "CONTINUATION-HOLD.json",
    "FOUNDATION-HOLD.json",
    "ORDINARY-HOLD.json",
    "SERVICE-VERIFY-HOLD.json",
    "SERVICE-VERIFYING.json",
}


def bootstrap_closed(root=Path("/var/lib/homelab-bootstrap")):
    if root.exists() or root.is_symlink():
        require(root.is_dir() and not root.is_symlink(), "Preserve bootstrap maintenance custody")
        no_markers(root, bootstrap=True)


def custody_paths(root, work):
    """One unchanged lock order for deployment and read-only backup custody."""
    return [(root / 'database-network.lock', True),
            (work / 'workflow.lock', False), (work / 'deployment.lock', False)]


def custody_markers(root, work):
    """One unchanged refusal boundary shared by deployment and recovery."""
    no_markers(root)
    coordinated = [*root.glob("database-network-cutover-*"),
                   *root.glob("database-server-cutover-*")]
    for directory in [work, *coordinated]:
        private_directory(directory)
        no_markers(directory, own_ordinary=directory == work)
        require(
            not any(
                p.exists() or p.is_symlink()
                for p in directory.glob("*HOLD.json")
                if p != (work/'ORDINARY-HOLD.json')
            )
            and not any(
                (directory / n).exists() or (directory / n).is_symlink()
                for n in HOLDS - {"ORDINARY-HOLD.json"}
            )
            and not (
                (directory / "VERIFYING.json").exists()
                or (directory / "VERIFYING.json").is_symlink()
            ),
            "Preserve an unresolved operation or verification hold",
        )
    for child in work.iterdir():
        if child.name.startswith("database-"):
            require(not child.is_symlink(), "Preserve unexpected nested custody")
            if child.is_dir():
                private_directory(child)
                no_markers(child)
    require(
        not any(work.glob("database-*/*HOLD.json")),
        "Preserve a nested database operation hold",
    )


class DeploymentAttempt:
    """Own an existing state directory and one GitHub run's ordered phase evidence."""

    def __init__(self, cfg, binding, phases, *, prepare_inputs=None):
        self.cfg = cfg
        self.custody_identity = None
        self.receipt_checked = False
        self.target_id = target.key(cfg)
        if not target.physical(cfg):
            self.vmid = self.target_id
        self.root = Path(cfg["paths"]["state_root"])
        self.work = self.root / str(self.target_id)
        self.backend_path = target.state_path(self.work, target.binding(cfg))
        self.binding = binding
        require(prepare_inputs is None or (cfg.get('schema') in target.SCHEMAS
                and binding is None and callable(prepare_inputs)),
                'Only component static inputs may prepare under the existing attempt locks')
        self.prepare_inputs = prepare_inputs
        self.phases = phases
        self.hold = self.work / "ORDINARY-HOLD.json"
        self.canonical = self.work / "ordinary-complete.json"
        self.receipt = self.canonical
        self.locks = ExitStack()

    def __enter__(self):
        require(self.cfg.get('schema') in target.SCHEMAS,
                'New attempts require the component guest contract')
        if self.prepare_inputs is None:
            component_generation.binding(self.binding)
        private_directory(self.root)
        private_directory(self.work, create=not self.work.exists())
        try:
            for path, shared in custody_paths(self.root, self.work):
                fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
                stream = self.locks.enter_context(os.fdopen(fd, "a+"))
                fcntl.flock(
                    stream, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB
                )
            custody_markers(self.root, self.work)
            if self.prepare_inputs is not None:
                # Existing ordinary custody is verification-only. No selected
                # app secret/account inputs are accepted by this callback.
                self.binding = self.prepare_inputs(not (self.hold.exists() or self.hold.is_symlink()))
                component_generation.binding(self.binding)
            self.receipt = component_current.owner_path(self.work)
            from component_recovery import enabled
            require(not component_current.exists(self.work/component_current.NAME) or enabled(),
                    'Effective recovery state requires the versioned generated CD entry point')
            self._require_backend()
            self.custody_identity = component_generation.current(self)
            return self
        except BaseException:
            self.locks.close()
            raise

    def __exit__(self, *exc):
        try:
            from component_recovery import record_failure
            record_failure(self, exc[1])
        finally:
            self.locks.__exit__(*exc)

    def _require_backend(self):
        """Only an empty guest history may start without its backend."""
        try:
            info = self.backend_path.lstat()
        except FileNotFoundError:
            records = [
                self.work / name
                for name in (
                    "ssh-trust.json",
                    "host-key-evidence.json",
                    "plan.json",
                    "applied.json",
                    "started.json",
                    "rollout-complete.json",
                    "foundation-complete.json",
                )
            ]
            records.extend(self.work.glob("ordinary-*"))
            records.extend(self.work.glob("terraform.tfstate.*"))
            records.extend(self.work.glob("physical-state.json*"))
            require(
                not any(p.exists() or p.is_symlink() for p in records),
                "Guest custody exists without its backend; no automatic recreation",
            )
        else:
            require(
                stat.S_ISREG(info.st_mode),
                "Preserve a backend that is not a regular file",
            )

    def completed(self, is_ancestor):
        if self.receipt.exists() or self.receipt.is_symlink():
            self._select_run()
            old = json.loads(regular(self.receipt, private=True))
            require(component_current.owned(old, Path(old.get('operation', ''))),
                    'Current ownership requires a genuine component ordinary success')
            require(
                old.get("workflow") == self.workflow
                and type(old.get("run_number")) is int
                and 0 < old["run_number"] <= self.run_number,
                "Preserve deployment ownership and reject older workflow runs",
            )
            require(
                isinstance(old.get("site_revision"), str)
                and re.fullmatch("[0-9a-f]{40}", old["site_revision"])
                and is_ancestor(
                    self.workspace, old["site_revision"], self.site_revision
                ),
                "Never roll back an already deployed private-source revision",
            )
            if old["run_number"] != self.run_number:
                self.receipt_checked = True
                return False
            require(
                old.get("operation") == str(self.operation)
                and old["site_revision"] == self.site_revision,
                "A completed run cannot replay under another attempt",
            )
            require(
                old.get("status") == "passed"
                and old.get("binding") == self.binding
                and old.get("state_sha256") == sha(self.backend_path),
                "A completed run changed its binding or backend; no replay",
            )
            require(
                not self.hold.exists() and not self.hold.is_symlink(),
                "Preserve an interrupted deployment",
            )
            self.receipt_checked = True
            return True
        self.receipt_checked = True
        return False

    def _select_run(self):
        identity = "-".join(
            os.environ.get(k, "") for k in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT")
        )
        require(
            re.fullmatch(r"[1-9][0-9]*-[1-9][0-9]*", identity),
            "Use the identified merge-triggered deployment run",
        )
        number = os.environ.get("GITHUB_RUN_NUMBER", "")
        self.workflow = [
            os.environ.get("GITHUB_REPOSITORY", ""),
            os.environ.get("HOMELAB_DEPLOYMENT_WORKFLOW", "").partition("@")[0],
        ]
        require(
            re.fullmatch(r"[1-9][0-9]*", number)
            and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", self.workflow[0])
            and re.fullmatch(
                re.escape(self.workflow[0])
                + r"/\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml",
                self.workflow[1],
            ),
            "Require the identified private workflow and its run sequence",
        )
        self.run_number = int(number)
        self.site_revision = os.environ.get("GITHUB_SHA", "")
        self.workspace = Path(os.environ.get("GITHUB_WORKSPACE", ""))
        require(
            re.fullmatch("[0-9a-f]{40}", self.site_revision)
            and self.workspace.is_absolute()
            and self.workspace.is_dir(),
            "Require the checked-out private source and immutable revision",
        )
        self.operation = self.work / ("ordinary-" + identity)
        self.marker = {
            "binding": self.binding,
            "operation": str(self.operation),
            "automatic_retry": False,
            "workflow": self.workflow,
            "run_number": self.run_number,
            "site_revision": self.site_revision,
        }
        if hasattr(self, "previous_ordinary_sha256"):
            self.marker["previous_ordinary_sha256"] = self.previous_ordinary_sha256

    def begin_infrastructure(self):
        require(self.receipt_checked, "Validate ordinary receipt provenance before mutation")
        self._select_run()
        require(
            not self.hold.exists()
            and not self.hold.is_symlink()
            and not self.operation.exists(),
            "An existing attempt requires review; no replay",
        )
        private_directory(self.operation, create=True)
        write_new(self.hold, encoded(self.marker))
        from component_checkpoint import claim
        claim(self)
        from component_recovery import begin
        begin(self)

    def infrastructure_complete(self, result):
        state_hash, identity = component_generation.backend(self.work, target.member(self.cfg))
        require(component_generation.identity_extension(self.custody_identity, identity,
                    () if target.physical(self.cfg) else component_generation.ip_filter_slots(self.cfg['guest']['interfaces']))
                and result['state_sha256'] == state_hash,
                'The applied backend differs from its owned identity')
        self.custody_identity = identity
        result = dict(result, state_identity=identity)
        write_new(
            self.operation / "infrastructure-complete.json",
            encoded({"binding": self.binding, **result}),
        )

    def _phase_payload(self, phase, payload):
        require(self.binding.get('schema') == BINDING_SCHEMA,
                'New phases require the versioned component input binding')
        app = self.cfg['deployment']['payload_phases'].get(phase)
        require((app is None and payload is None) or
                (isinstance(payload, AppPayload) and payload.app == app and
                 payload.identity == self.cfg['deployment']['input_identity'] == self.binding['input_identity']
                 and payload.directory == Path(self.binding['app_inputs_directory'])/app),
                'Bind exactly this phase selected-app payload')
        return payload.check() if payload is not None else None

    def phase_ready(self, phase):
        require(self.receipt_checked, "Validate ordinary receipt provenance before mutation")
        self._select_run()
        require(
            regular(self.hold, private=True) == encoded(self.marker),
            "Only the same run may complete this attempt",
        )
        ready = json.loads(
            regular(self.operation / "infrastructure-complete.json", private=True)
        )
        require(
            ready["binding"] == self.binding
            and ready["state_sha256"] == sha(self.backend_path)
            and not (self.operation / (phase + "-started.json")).exists(),
            "Preserve changed or interrupted phase custody",
        )
        for previous in self.phases[: self.phases.index(phase)]:
            require(
                json.loads(
                    regular(
                        self.operation / (previous + "-complete.json"), private=True
                    )
                )["binding"]
                == self.binding,
                "Complete the preceding phase before its consumer",
            )
        return ready

    def begin_phase(self, phase, *, payload=None):
        ready = self.phase_ready(phase)
        selected = self._phase_payload(phase, payload)
        marker = dict(self.marker, phase_inputs=selected) if selected is not None else self.marker
        write_new(self.operation / (phase + "-started.json"), encoded(marker))
        if selected is not None:
            ready = dict(ready, phase_inputs=selected)
        return ready

    def phase_complete(self, phase, result, ready, *, payload=None):
        require(
            regular(self.hold, private=True) == encoded(self.marker),
            "Deployment hold ownership changed",
        )
        require(
            sha(self.backend_path) == ready["state_sha256"],
            "Backend state changed during the phase; preserve its hold and evidence",
        )
        selected = self._phase_payload(phase, payload)
        marker = dict(self.marker, phase_inputs=selected) if selected is not None else self.marker
        require(regular(self.operation / (phase + '-started.json'), private=True) == encoded(marker)
                and ready.get('phase_inputs') == selected,
                'Selected-app payload changed during the phase')
        record = {"binding": self.binding, "result": result}
        if selected is not None:
            record['phase_inputs'] = selected
        write_new(
            self.operation / (phase + "-complete.json"),
            encoded(record),
        )
        if phase != self.phases[-1]:
            return result["changed"]
        changed = ready["changed"] or any(
            json.loads(regular(self.operation / (p + "-complete.json"), private=True))[
                "result"
            ]["changed"]
            for p in self.phases
        )
        receipt = {
            "status": "passed",
            "binding": self.binding,
            "state_sha256": ready["state_sha256"],
            "result": result,
            "workflow": self.workflow,
            "run_number": self.run_number,
            "site_revision": self.site_revision,
            "operation": str(self.operation),
        }
        receipt['schema'] = 'homelab-component-ordinary-complete-v1'
        receipt['phase_inputs'] = {p: json.loads(regular(
            self.operation / (p + '-complete.json'), private=True)).get('phase_inputs')
            for p in self.phases}
        receipt["state_identity"] = ready["state_identity"]
        require(
            regular(self.hold, private=True) == encoded(self.marker),
            "Deployment hold ownership changed",
        )
        write_new(self.operation / "complete.json", encoded(receipt))
        from component_recovery import enabled
        if enabled():
            return changed
        replace_receipt(self.canonical, receipt)
        require(
            regular(self.hold, private=True) == encoded(self.marker),
            "Deployment hold ownership changed",
        )
        self.hold.unlink()
        sync(self.work)
        return changed
