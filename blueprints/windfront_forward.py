"""Verify a held first WindFront installation, then finish only skipped agents."""
from pathlib import Path
import json
import re

import backup_agent
import component_ansible
import component_current as current
import component_generation as generation
import component_guest
import component_inputs
import component_input_secrets
import component_payload
import component_prepare
import component_recovery as recovery
import component_restore
import proxmox_guest
from private_io import encoded, private_directory, read_json, regular, require, sha, write_new


def agents(cfg, previous, environment):
    """Prepare agent inputs locally; never prepare or execute an app phase."""
    clean = {key: value for key, value in environment.items()
             if not key.startswith(component_input_secrets.PREFIX)}
    regular(Path(cfg['paths']['state_root'])/'monitoring-credentials'/('guest-'+str(cfg['guest']['vmid'])+'.json'), private=True)
    monitor = component_prepare.prepare_agent(cfg, clean)
    parent = component_inputs.app_directory(cfg, create=True)
    backup = component_payload.prepare(parent, cfg['deployment']['input_identity'], 'backup-agent',
        {'application.json': encoded(cfg['app']['backup']), **backup_agent.inputs(cfg['app']['backup'])})
    result = {}
    for phase, payload in ((component_guest.AGENT_PHASE, monitor), (component_guest.BACKUP_PHASE, backup)):
        proof = previous['phase_inputs'][phase]
        old = component_payload.AppPayload.load(Path(previous['binding']['app_inputs_directory'])/proof['app'], proof)
        fingerprints = [{k: v for k, v in json.loads(item.manifest)['files'].items() if k != 'application.json'}
                        for item in (old, payload)]
        require(fingerprints[0] == fingerprints[1], 'Preserve every commissioned agent credential byte')
        result[phase] = payload.check()
    return result


def finish_agent(cfg, work, folder, selected, phase):
    """Resume proven completions only; a submitted uncertain write is never replayed."""
    proof = selected['phase_inputs'][phase]
    started, complete = folder/(phase+'-started.json'), folder/(phase+'-complete.json')
    request = {'binding': selected['binding'], 'phase_inputs': proof, 'implementation_sha256': sha(__file__)}
    if current.exists(started):
        require(read_json(started, private=True) == request
                and read_json(complete, private=True) == dict(request, status='passed'),
                'Preserve an interrupted or changed WindFront agent completion; do not replay it')
        return
    require(not current.exists(complete), 'Preserve an unowned forward completion')
    payload = component_payload.AppPayload.load(Path(selected['binding']['app_inputs_directory'])/proof['app'], proof)
    write_new(started, encoded(request))
    component_ansible.run_phase(cfg, Path(cfg['deployment']['input_directory'])/'site.json', work, folder,
        selected['binding'], phase, payload=payload, previously_owned=True)
    write_new(complete, encoded(dict(request, status='passed')))


def requested(site, guest, packet, cfg, environment):
    ticket = Path(site)/'windfront-forward.json'
    if not current.exists(ticket):
        return
    request = read_json(ticket)
    generation.shape(request, {'guest', 'operation', 'hold_sha256'})
    require(isinstance(request['guest'], str) and re.fullmatch('[a-z][a-z0-9_-]{0,62}', request['guest']),
            'Select one declared guest in the WindFront approval')
    require(isinstance(request['operation'], str) and re.fullmatch(r'ordinary-[1-9][0-9]*-[1-9][0-9]*', request['operation'])
            and isinstance(request['hold_sha256'], str) and re.fullmatch('[0-9a-f]{64}', request['hold_sha256']),
            'Bind the approved WindFront operation and hold digest')
    if request['guest'] != guest:
        return
    repository = environment['GITHUB_REPOSITORY']
    workflow = repository+'/.github/workflows/deploy.yml'
    require(environment['GITHUB_WORKFLOW_REF'] == workflow+'@refs/heads/main' and recovery.enabled(),
            'Use protected ordinary CD for the approved WindFront completion')
    with recovery.locked(cfg) as work:
        hold = work/'ORDINARY-HOLD.json'
        if not current.exists(hold):
            return
        marker = read_json(hold, private=True)
        operation = work/request['operation']
        if marker['operation'] != str(operation):
            return
        require(sha(hold) == request['hold_sha256'] and marker['workflow'] == [repository, workflow],
                'Preserve foreign or changed holds')
        state = current.read(work)
        if state and operation.name in state[0]['resolved']:
            return  # Existing pending recovery finishes an interrupted verified publication.
        saved = recovery.baseline(operation, cfg)
        require(saved['marker'] == marker, 'Preserve the sealed failed deployment')
        previous_path, previous, previous_cfg = recovery.owner(saved, work)
        require(sha(current.owner_path(work)) == sha(previous_path), 'Preserve the current accepted owner')
        recovery.forward_settled(operation, marker)
        held, apps = generation.sealed_inputs(marker['binding'])
        _, prior_apps = generation.sealed_inputs(previous['binding'])
        added = set(apps) - set(prior_apps)
        require(cfg == held and len(prior_apps) == 1 and next(iter(prior_apps.values()))['adapter'] == 'traefik'
                and set(prior_apps) < set(apps) and len(added) == 1,
                'Keep the held guest unchanged and add only its first WindFront app')
        require(recovery.monitoring_ownership(previous_cfg) == recovery.monitoring_ownership(cfg),
                'Preserve existing monitoring ownership and configuration')
        generation.backup_continuity(previous_cfg['app'], cfg['app'])
        app = apps[added.pop()]
        phase = app['identity']['phase']
        require(app['adapter'] == 'windfront' and app['lifecycle'] == 'fresh'
                and not app['storage_paths'] and not app.get('devices'), 'Adopt only the stateless WindFront UI')
        phases = cfg['deployment']['phases']
        agent_phases = [component_guest.AGENT_PHASE, component_guest.BACKUP_PHASE]
        before = previous_cfg['deployment']['phases'][:-2]
        require(previous_cfg['deployment']['phases'][-2:] == agent_phases
                and phases == [*before, phase, *agent_phases], 'Finish only the two skipped, previously owned agents')
        require(not current.exists(operation/'complete.json')
                and {p.name for p in operation.glob('*-started.json')} == {p+'-started.json' for p in [*before, phase]}
                and {p.name for p in operation.glob('*-complete.json')} == {'infrastructure-complete.json', *[p+'-complete.json' for p in before]},
                'Require completed earlier phases and an interrupted UI before either agent started')
        proofs = {'preparation': None}
        for step in [*before, phase]:
            started = read_json(operation/(step+'-started.json'), private=True)
            proof = None if step == 'preparation' else started['phase_inputs']
            require(started == (marker if proof is None else dict(marker, phase_inputs=proof)),
                    'Preserve every exact original phase start')
            if proof is not None:
                component_payload.AppPayload.load(Path(marker['binding']['app_inputs_directory'])/proof['app'], proof)
                require(proof['app'] == cfg['deployment']['payload_phases'][step], 'Bind the original app payload to its phase')
            proofs[step] = proof
            if step != phase:
                complete = read_json(operation/(step+'-complete.json'), private=True)
                require(complete['binding'] == marker['binding'] and complete.get('phase_inputs') == proof
                        and complete['result']['status'] == 'passed', 'Require successful earlier phase outcomes')
        limits = list(operation.glob('*-rollback-limit.json'))
        selection = component_restore.descriptor({'binding': marker['binding'], 'phase_inputs': {phase: proofs[phase]}}, cfg)
        additions = sorted(set(selection['files']) - set(read_json(operation/'controls-before.json', private=True)['files']))
        require(limits == [operation/(phase+'-rollback-limit.json')] and additions
                and read_json(limits[0], private=True) == {'schema': 'homelab-component-rollback-limit-v1',
                    'phase': phase, 'new_control_paths': additions}, 'Bind only the original UI control additions')
        infra = read_json(operation/'infrastructure-complete.json', private=True)
        require(infra['binding'] == marker['binding'] and generation.backend(work, {
            'vmid': cfg['guest']['vmid'], 'node': cfg['site']['node']}) == (infra['state_sha256'], infra['state_identity']),
            'Preserve settled infrastructure before contacting the guest')
        recovery_folder = work/operation.name.replace('ordinary-', 'recovery-', 1)
        require(read_json(recovery_folder/'result.json', private=True)['status'] == 'recovery_required',
                'Require the preserved failed rollback decision')
        folder = recovery_folder/'windfront-forward'
        private_directory(folder, create=not folder.exists())
        recovery.once(folder/'packet.json', packet)
        prepared, source = component_inputs.prepare(folder/'packet.json', Path(cfg['deployment']['input_directory']).parent.parent, create=False)
        binding = component_inputs.binding(cfg, source)
        require(prepared == cfg and binding == dict(marker['binding'], source_sha256=binding['source_sha256']),
                'Preserve all held inputs; only the reviewed implementation may change')
        selected = {'binding': binding, 'phase_inputs': proofs, 'site_revision': environment['GITHUB_SHA']}
        inspect = recovery.attempt_directory(folder, 'infrastructure')
        proxmox_guest.infrastructure(cfg, source, work, inspect, binding, state_identity=infra['state_identity'],
            previous_configuration=previous_cfg, recovery=True, verify_only=True)
        selection = component_restore.descriptor(selected, cfg)
        component_restore.expected(selection, component_restore.execute(cfg, folder, selection, mode='capture'))
        selected['phase_inputs'].update(agents(cfg, previous, environment))
        for agent in agent_phases:
            finish_agent(cfg, work, folder, selected, agent)
        recovery.reconcile(cfg, operation, previous_path, selected, reason='Verified the approved first WindFront installation and completed skipped agents',
            actor_context='protected-main-reconciliation', pending_forward=True)
