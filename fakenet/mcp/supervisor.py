# Copyright 2026 Google LLC
"""Single MCP supervisor for a separately Job-contained FakeNet lifecycle."""

import hashlib
import logging
import os
import sys
import threading
import time
from pathlib import Path

from fakenet.mcp import errors

logger = logging.getLogger('fakenetng-mcp.supervisor')
HEALTH_INTERVAL_SECONDS = 2.0
# The health observation consumes the run log from a moving offset:
# every appended byte is seen, and the recent window stays available.
LOG_WINDOW_BYTES = 65536
LOG_READ_LIMIT_BYTES = 4 * 1024 * 1024
RESTART_SETTLE_SECONDS = 5.0
STARTUP_NETWORK_DEADLINE_SECONDS = 30.0


def _assert_startup_network_ready(run_id, parsed, diagnostic_call):
    """Keep the pre-baseline check identical to FakeNet's diversion branch."""
    if str(parsed.fakenet_config.get('diverttraffic', '')).lower() != 'yes':
        return None
    return diagnostic_call(
        'pre-start-native-network', dict(run_id=run_id),
        time.monotonic() + STARTUP_NETWORK_DEADLINE_SECONDS)


def evaluate_health_evidence(detail, run_log):
    """The same three-input predicate is used by IPC and listener regression."""
    if not all(detail.get(k) for k in ('process_alive', 'init_evidence', 'probe')):
        return False, 'managed initialization/handle probe failed'
    if 'Traceback (most recent call last)' in run_log or 'Unhandled exception' in run_log:
        return False, 'unhandled exception in current run log'
    return True, None


class SupervisorStartError(RuntimeError):
    pass


class RealSupervisor:
    START_STABILITY_SECONDS = 2.0
    name = 'real'

    def __init__(self, coordination_cls=None, snapshot=None, baseline_store=None,
                 config_path_resolver=None, stop_grace_seconds=60,
                 health_interval=None, log_reader=None, probe_impl=None,
                 exclusion=None, artifacts_root=None, fault_injector=None,
                 start_guard=None, exit_evidence_backend='silent-process-exit-v1'):
        from fakenet.mcp.exit_backend import validate
        self._exit_backend = validate(exit_evidence_backend)
        self._snapshot = snapshot
        self._baseline_store = baseline_store
        self._config_path_resolver = config_path_resolver
        self._stop_grace = stop_grace_seconds
        self._start_guard = start_guard
        self._exclusion = dict(exclusion or {})
        self._artifacts_root = artifacts_root
        self._fakenet = None
        self._activity_lock = None
        self._lock = threading.RLock()
        self._exit_condition = threading.Condition(self._lock)
        import uuid
        self._exit_instance = str(uuid.uuid4())
        self._exit_capability = None
        self._exit_retention = None
        self._capability_owner = None
        self._last_exit_evidence = None
        self._health_stop = threading.Event()
        self._health_publication_lock = threading.Lock()
        self._health_thread = None
        self._health_cache = {'process_alive': False, 'init_evidence': False, 'probe': False}
        self._coordinator = None
        self._marker = None
        self._active_config_path = None
        self._run_dir = None
        self._log_offset = 0
        self._log_tail = b''
        self._log_reader = log_reader
        self._last_run_outcome = None
        self._last_managed_stacks = None
        self._last_managed_process = None
        self._last_final_filter = None
        self._endpoint_observation = None
        self._completed_failure_evidence = None
        from fakenet.mcp.diagnostic_process import DiagnosticOwner
        package = Path(sys.executable).parent if getattr(sys, 'frozen', False) else Path(__file__).resolve().parents[2]
        self._diagnostics = DiagnosticOwner(package)

    def health_detail(self, state, max_wait=0.05):
        # Observations are updated by a bounded IPC poll, never queried under
        # the lifecycle lock by HTTP handlers.
        return dict(self._health_cache)

    def _resolve_config_path(self, name, builtin):
        if self._config_path_resolver is None:
            raise SupervisorStartError('config path resolver missing')
        return self._config_path_resolver(name, builtin)

    def _result(self, state, reason=None):
        result = {'state': state, 'changed': True, 'failure_reason': reason,
                  'release_controller': state == 'stopped'}
        if state == 'failed':
            self._last_run_outcome = 'failed'
            result['last_run_outcome'] = 'failed'
        if state == 'stopped':
            result['run_id'] = None
            if self._last_run_outcome is not None:
                result['last_run_outcome'] = self._last_run_outcome
        elif self._marker:
            result.update(run_id=self._marker['run_id'],
                          controller=self._marker['controller_id'])
        return result

    def start(self, coordinator, controller, config_identity,
              restart_quiescence=False):
        if self._start_guard:
            self._start_guard()
        if os.name == 'nt' and self._fakenet is None:
            marker, corrupt = self._snapshot.read()
            if not corrupt and not (marker and marker['needs_recovery']):
                self._ensure_exit_capability()
        with self._lock:
            if self._start_guard:
                self._start_guard()
            if os.name != 'nt':
                raise SupervisorStartError('real lifecycle requires Windows')
            if self._fakenet is not None:
                raise SupervisorStartError('managed process already exists')
            if not self._finish_endpoint_observation():
                raise SupervisorStartError('previous endpoint observer cleanup unverified')
            marker, corrupt = self._snapshot.read()
            if corrupt or (marker and marker['needs_recovery']):
                raise SupervisorStartError('unresolved recovery responsibility')
            from fakenet.fakenet import Fakenet
            from fakenet.mcp.configlock import ActivityLock
            from fakenet.mcp.managed import ManagedProcess
            self._coordinator = coordinator
            config_path = self._resolve_config_path(config_identity['name'],
                                                    config_identity.get('builtin'))
            self._activity_lock = ActivityLock(config_path).acquire()
            self._active_config_path = config_path
            try:
                digest = hashlib.sha256(Path(config_path).read_bytes()).hexdigest()
                if digest != config_identity['sha256']:
                    raise SupervisorStartError('locked configuration hash changed')
                parsed = Fakenet()
                parsed.parse_config(config_path)
                self._inject_exclusion(parsed)
                run_id = coordinator.new_run_id()
                self._last_run_outcome = None
                self._last_managed_stacks = None
                self._last_managed_process = None
                self._last_exit_evidence = None
                self._exit_retention = None
                self._last_final_filter = None
                self._run_dir = Path(self._artifacts_root) / 'runs' / run_id
                self._log_offset, self._log_tail = 0, b''
                self._run_dir.mkdir(parents=True, exist_ok=False)
                from fakenet.mcp.run_evidence import prepare_run_evidence
                prepare_run_evidence(self._run_dir, config_path, digest)
                from fakenet.mcp.endpoint_observation import EndpointObservation
                self._endpoint_observation = EndpointObservation(self._run_dir, run_id)
                self._endpoint_observation.start()
                for key in ('dumppacketsfileprefix', 'dumphttpwebroot'):
                    value = str(parsed.diverter_config.get(key, '') or '').strip()
                    if value and not os.path.isabs(value):
                        parsed.diverter_config[key] = str(self._run_dir / value)
                from fakenet.mcp.baseline import settle_dead_socket_rows
                settle_dead_socket_rows()
                _assert_startup_network_ready(run_id, parsed, self._diagnostic_call)
                from fakenet.isolated_takeover import settings as isolated_settings
                if isolated_settings(parsed.diverter_config) is not None:
                    saved = self._baseline_store.save(
                        run_id, isolated_takeover_config=parsed.diverter_config)
                else:
                    saved = self._baseline_store.save(run_id)
                self._endpoint_observation.retain_baseline_owners(self._baseline_store.load(run_id))
                self._marker = dict(run_id=run_id, controller_id=controller,
                                    state_version=coordinator.snapshot()['state_version'],
                                    command_id=coordinator.current_command_id,
                                    config_sha256=digest, baseline_path=saved['path'],
                                    needs_recovery=True)
                self._snapshot.write(**self._marker)
                coordinator.restore_responsibility(self._marker, 'starting')
                root = (Path(sys.executable).parent if getattr(sys, 'frozen', False)
                        else Path(__file__).resolve().parents[2])
                self._fakenet = ManagedProcess(run_id, self._run_dir, root)
                self._fakenet.initialize()
                self._fakenet.wait_ready()
                from fakenet.mcp.exit_backend import retention
                from fakenet.mcp.service_stop import process_identity
                self._exit_retention = retention(self._exit_backend, run_id, self._fakenet.identity,
                    process_identity(), self._exit_instance, root)
                self._exit_retention.initialize()
                self._fakenet.observe_creation('before_start')
                diverter_config = dict(parsed.diverter_config)
                if restart_quiescence:
                    # Runtime-only adoption marker for the restart lifecycle
                    # (user-approved option A, 2026-09-28).  A real boolean
                    # cannot come from a configuration file, where every
                    # value is a string, so only this path can enable it.
                    diverter_config[
                        '_runtime_process_redirect_restart_adopt'] = True
                detail = self._fakenet.request('start', {
                    'config_path': str(config_path),
                    'fakenet_config': parsed.fakenet_config,
                    'diverter_config': diverter_config}, timeout=30)
                self._health_cache = dict(detail, process_alive=self._fakenet.alive(),
                                          identity=self._fakenet.identity)
                self._last_final_filter = detail.get('final_filter')
                if not all(self._health_cache.get(k) for k in
                           ('process_alive', 'init_evidence', 'probe')):
                    raise SupervisorStartError('managed initialization/active probe failed')
                # Stability window: the managed child reports healthy as soon
                # as its WinDivert handle opens, but the kernel driver needs a
                # brief interval to attach filters and route packets. A probe
                # released during-start connects through the un-routed stack
                # and escapes to the real internet when healthy is returned
                # in this gap (discovery100-21: 62-69 second window between
                # the restart response and the child's first actual packet).
                time.sleep(self.START_STABILITY_SECONDS)
                stable = self._fakenet.request('health', timeout=10)
                self._health_cache.update(stable,
                                          process_alive=self._fakenet.alive())
                if not all(self._health_cache.get(k) for k in
                           ('process_alive', 'init_evidence', 'probe')):
                    raise SupervisorStartError(
                        'managed probe unstable after %s second stability window'
                        % self.START_STABILITY_SECONDS)
                if coordinator.operation_fenced:
                    return self._result('failed', 'start completed after pre-stop timeout')
                self._health_stop.clear()
                self._health_thread = threading.Thread(target=self._health_loop,
                                                        name='fakenet-health', daemon=True)
                self._health_thread.start()
                return dict(self._result('healthy'), run_id=run_id, controller=controller,
                            config_identity=config_identity)
            except BaseException as exc:
                reason = 'managed start failed: ' + repr(exc)
                coordinator.update_health_state('failed', reason)
                if self._marker and self._marker['needs_recovery']:
                    self._collect_incident(reason)
                    result = self.stop(coordinator)
                    coordinator.record_terminal_failure(reason)
                    return dict(result, last_run_outcome='failed', failure_reason=reason)
                if self._activity_lock:
                    self._activity_lock.release()
                    self._activity_lock = None
                self._finish_endpoint_observation()
                raise

    def _ensure_exit_capability(self):
        owner = getattr(self, '_capability_owner', None)
        if owner is not None:
            if not owner.ended():
                raise SupervisorStartError('previous native capability ownership unresolved')
            self._capability_owner = None
        if self._diagnostics.pending():
            raise SupervisorStartError('previous diagnostic Job end unconfirmed')
        from fakenet.mcp.exit_installation import verify
        from fakenet.mcp.exit_capability import NativeCapabilityOwner, verify_native
        from fakenet.mcp.service_stop import process_identity
        if self._exit_retention is not None:
            previous = self._exit_retention.result or {}
            if (not self._exit_retention.done.is_set() or not previous.get('helper_ended')
                    or not previous.get('retained_target_handle_closed')
                    or not self._exit_retention.resources_ended()):
                # A previous failure keeps ownership; one bounded continuation
                # resolves it exactly when the owned objects have since ended.
                if self._exit_retention.done.is_set():
                    previous = self._exit_retention.settle(time.monotonic() + 60) or previous
                if (not self._exit_retention.done.is_set() or not previous.get('helper_ended')
                        or not previous.get('retained_target_handle_closed')
                    or not self._exit_retention.resources_ended()):
                    raise SupervisorStartError('previous exit evidence cleanup unverified')
        package = Path(sys.executable).parent
        if self._exit_backend == 'silent-process-exit-v1':
            verify(package)
        else:
            verify(package, backend=self._exit_backend)
        if self._exit_capability is None:
            options = {} if self._exit_backend == 'silent-process-exit-v1' else dict(backend=self._exit_backend)
            owner = NativeCapabilityOwner(package, process_identity(), self._exit_instance, **options)
            self._capability_owner = owner
            result = verify_native(package, owner.supervisor_identity, self._exit_instance, owner=owner)
            if not owner.ended() or owner._cancel.is_set():
                raise SupervisorStartError('native capability cleanup/cancellation unconfirmed')
            self._exit_capability = result
            if self._capability_owner is owner:
                self._capability_owner = None

    def _await_exit_evidence(self, deadline):
        retained = self._exit_retention
        if retained is None:
            return None
        with self._exit_condition:
            report = retained.wait(self._exit_condition, deadline)
            if report is not None and not (report.get('helper_ended') and
                                           report.get('retained_target_handle_closed') and retained.resources_ended()):
                # The owner's first pass may have ended with unresolved
                # objects; give it one bounded continuation before reporting.
                settled = retained.settle(deadline)
                if settled is not None:
                    report = settled
        self._last_exit_evidence = report
        return report

    def _finish_endpoint_observation(self, deadline=None):
        observation = getattr(self, '_endpoint_observation', None)
        if observation is None:
            return True
        try:
            report = observation.finish(deadline)
            if report.get('absent'):
                release = getattr(observation, 'release_owner_handles', None)
                if release is not None:
                    release()
                return True
        except Exception:
            logger.exception('endpoint observation finalization failed')
        return False

    def _publish_health(self, child, state, evidence, reason=None):
        # Publication is short and never performs IPC or file I/O. Stop takes
        # the same lock after revoking observations, so an in-flight probe
        # cannot restore healthy while the engine is being torn down.
        with self._health_publication_lock:
            if self._health_stop.is_set() or self._fakenet is not child:
                return False
            self._health_cache = dict(evidence)
            if evidence.get('final_filter'):
                self._last_final_filter = evidence['final_filter']
            self._coordinator.update_health_state(state, reason)
            from fakenet.mcp.managed import record_ipc
            record_ipc(self._run_dir, 'parent', 'health_state',
                       {'run_id': child.run_id, 'state': state,
                        'identity': child.identity, 'reason': reason})
            return True

    def _observe_run_log(self):
        """Return every log byte observed since the previous probe.

        The consumed range is judged in full: truncating before the check
        would drop a fault that sits earlier in a burst.  The retained
        window is only for continuity across probes, and a rotated or
        truncated file restarts the observation.
        """
        if not self._run_dir:
            return ''
        run_log = Path(self._run_dir) / 'run.log'
        if not run_log.exists():
            return ''
        if run_log.stat().st_size < self._log_offset:
            self._log_offset, self._log_tail = 0, b''
        with run_log.open('rb') as stream:
            stream.seek(self._log_offset)
            window = stream.read(LOG_READ_LIMIT_BYTES)
            self._log_offset += len(window)
        consumed = self._log_tail + window
        self._log_tail = consumed[-LOG_WINDOW_BYTES:]
        return consumed.decode('utf-8', 'replace')

    def _health_loop(self):
        failures = 0
        next_probe = time.monotonic() + HEALTH_INTERVAL_SECONDS
        while not self._health_stop.wait(max(0, next_probe - time.monotonic())):
            # The period is between request starts, not an extra sleep after
            # a one-second timeout (which would stretch it to three seconds).
            next_probe = time.monotonic() + HEALTH_INTERVAL_SECONDS
            child = self._fakenet
            if child is None:
                return
            try:
                detail = child.request('health', timeout=1)
                evidence = dict(detail, process_alive=child.alive(), identity=child.identity)
                log_text = self._observe_run_log()
                healthy, reason = evaluate_health_evidence(evidence, log_text)
                if not healthy:
                    raise RuntimeError(reason)
                failures = 0
                if not self._publish_health(child, 'healthy', evidence):
                    return
                continue
            except TimeoutError as exc:
                failures += 1
                reason = str(exc)
                if failures < 2:
                    if not self._publish_health(child, 'degraded', dict(self._health_cache, probe=False), reason):
                        return
                    continue
            except BaseException as exc:
                reason = str(exc)
            if not self._publish_health(child, 'failed', dict(self._health_cache, probe=False), reason):
                return
            self._collect_incident(reason)
            # Never race an already accepted operation or fall back to a raw
            # uncoordinated stop. Its existing bounded operation finishes
            # first; protective convergence still runs afterwards, so a slow
            # accepted operation delays the stop instead of cancelling it.
            if self._coordinator.wait_for_idle(60):
                self._submit_protective_stop()
            else:
                # The accepted operation is still in flight. Protection keeps
                # its single responsibility on a bounded waiter, so a late
                # completion is still converged instead of abandoned.
                logger.error('accepted operation still in flight after 60s; '
                             'deferring protective convergence to its end')
                self._coordinator.recover_when_idle(self._submit_protective_stop)
            self._coordinator.record_terminal_failure(reason)
            return

    def _submit_protective_stop(self):
        import uuid

        try:
            self._coordinator.submit(
                command_id='protective-' + str(uuid.uuid4()),
                expected_version=self._coordinator.snapshot()['state_version'],
                controller=self._coordinator.controller, controller_valid=True,
                kind='protective_stop', describe={}, internal=True,
                execute=lambda c: self.stop(c))
        except Exception:
            logger.exception('protective stop could not complete')

    def stop(self, coordinator, baseline_audit=True, deadline=None):
        deadline = deadline or time.monotonic() + self._stop_grace + 360
        if not self._lock.acquire(timeout=max(0, deadline - time.monotonic())):
            return self._result('failed', 'lifecycle lock deadline exceeded')
        try:
            self._health_stop.set()
            capability = getattr(self, '_capability_owner', None)
            if capability is not None:
                cleaned = capability.cleanup(deadline)
                self._last_exit_evidence = dict(kind='native-capability',
                    complete=bool(capability.result and capability.result.get('passed')),
                    error=capability.failure, cleanup_errors=list(capability.cleanup_errors),
                    resources_ended=capability.ended())
                if capability.failure:
                    self._last_run_outcome = 'failed'
                if not cleaned:
                    return self._result('failed', 'native capability cleanup unconfirmed: ' +
                        str(dict(error=capability.failure, cleanup_errors=capability.cleanup_errors)))
                self._capability_owner = None
            child = self._fakenet
            if child is not None and not getattr(child, 'initialized', True):
                if not child.cleanup(deadline):
                    return self._result('failed', 'managed initialization cleanup unconfirmed: ' +
                        str(dict(error=child.failure, cleanup_errors=child.cleanup_errors)))
                self._last_managed_process = dict(identity=child.identity,
                    initialization_error=child.failure, cleanup_errors=list(child.cleanup_errors))
                self._fakenet = None
            marker, corrupt = self._snapshot.read()
            if corrupt:
                return self._result('failed', 'recovery snapshot corrupt')
            self._marker = marker
            if marker and marker['needs_recovery']:
                expected = self._baseline_store.root / (marker['run_id'] + '.json')
                if Path(marker['baseline_path']).resolve() != expected.resolve():
                    return self._result('failed', 'baseline identity/path mismatch')
                if coordinator.current_command_id:
                    marker = dict(marker, command_id=coordinator.current_command_id,
                                  state_version=coordinator.snapshot()['state_version'])
                    self._snapshot.write(**marker)
                    self._marker = marker
            if self._fakenet is None and not (marker and marker['needs_recovery']):
                if self._exit_retention is not None:
                    self._await_exit_evidence(deadline)
                    if not self._exit_retention.resources_ended():
                        return self._result('failed', 'exit ownership cleanup unconfirmed')
                if not self._finish_endpoint_observation(deadline):
                    return self._result('failed', 'endpoint observation cleanup unverified')
                if self._activity_lock:
                    self._activity_lock.release()
                    self._activity_lock = None
                return dict(self._result('stopped'), changed=False)
            if not marker or not marker['run_id']:
                return self._result('failed', 'managed run has no recovery identity')
            self._coordinator = coordinator
            with self._health_publication_lock:
                if coordinator.snapshot()['state'] != 'failed':
                    coordinator.update_health_state('recovering')
            reason = None
            if self._fakenet is not None:
                grace_deadline = min(deadline, time.monotonic() + self._stop_grace)
                try:
                    self._last_managed_stacks = self._fakenet.request('stacks', timeout=min(
                        1, max(0, grace_deadline - time.monotonic())))['stacks']
                    if self._exit_retention is not None and self._exit_retention.intent is not None:
                        self._exit_retention.intent.publish(grace_deadline)
                    self._fakenet.request('stop', timeout=max(0, grace_deadline - time.monotonic()))
                    while self._fakenet.job.members() and time.monotonic() < grace_deadline:
                        time.sleep(0.05)
                    if self._fakenet.job.members():
                        raise TimeoutError('managed descendants did not exit within stop grace')
                except BaseException as exc:
                    if self._exit_retention is not None and self._exit_retention.intent is not None:
                        self._exit_retention.intent.invalidate()
                        if isinstance(exc, TimeoutError):
                            # The engine hangs and is still alive: collect the
                            # root-cause dump now, before the Job ends the
                            # tree (the silent-process-exit report never fires
                            # for Job termination, so the helper never will).
                            # A failed collection must not overwrite the hang
                            # classification that drives the incident's dump.
                            try:
                                self._exit_retention.collect_owner_dump()
                            except BaseException as dump_exc:
                                logger.error('owner dump collection failed: %r', dump_exc)
                                self._health_cache['owner_dump_error'] = repr(dump_exc)
                    reason = str(exc)
                    coordinator.update_health_state('failed', reason)
                    # A lost stop reply can outlive the entire managed tree.
                    # Keep the failure outcome, but do not request a new dump
                    # from an already exited target. Unknown/live membership
                    # and protocol errors retain the normal evidence path.
                    exited_after_transport_failure = (
                        isinstance(exc, (TimeoutError, EOFError)) and
                        self._fakenet.job.poll() is not None and
                        not self._fakenet.job.members() and
                        self._completed_failure_evidence == (
                            marker['run_id'], self._fakenet.identity, reason))
                    if exited_after_transport_failure:
                        logger.warning('stop transport failed after verified Job exit: %s', reason)
                    else:
                        self._collect_incident(reason, deadline=deadline)
                try:
                    # Even a successful root stop may leave descendants. The
                    # Job is the sole scope and emptiness is independently read.
                    self._fakenet.terminate(min(deadline, time.monotonic() + 30))
                    self._last_managed_process = {
                        'identity': self._fakenet.identity,
                        'exit_code': self._fakenet.job.poll(),
                        'job_members': self._fakenet.job.members()}
                    self._fakenet.close()
                    self._fakenet = None
                except BaseException as exc:
                    return self._result('failed', 'Job termination failed: ' + repr(exc))
            exit_report = self._await_exit_evidence(min(deadline, time.monotonic() + 120))
            if exit_report is not None and not exit_report.get('complete'):
                reason = reason or 'managed exit evidence incomplete'
                self._last_run_outcome = 'failed'
            if self._health_cache.get('final_filter'):
                self._last_final_filter = self._health_cache['final_filter']
            self._health_cache = {'process_alive': False, 'init_evidence': False, 'probe': False}
            self._baseline_store.compensate(marker['run_id'], deadline)
            # Restoring the adapter DNS configuration (netsh restore plus the
            # Dnscache restart) makes NetBT/DHCPv6/Dnscache endpoints rebind,
            # and the recovery's own stop re-triggers that storm before the
            # audit samples it: NetBT returns 60..120 seconds after the churn
            # begins on the acceptance family (discovery100-113 5b8be3ae
            # outlasted both 30- and 90-second windows). The settle window
            # only bounds how long the audit waits for two identical samples,
            # so clean stops still return after the first two while a
            # mid-rebind audit waits for the system to actually settle.
            differences = self._baseline_store.full_audit_diff(marker['run_id'], deadline=deadline,
                                                              settle_seconds=150,
                                                              observation=self._endpoint_observation)
            if getattr(self._baseline_store, 'last_cross_boot_attribution', None):
                # Recovery can finish; the interrupted experiment did not.
                self._last_run_outcome = 'failed'
            if not self._finish_endpoint_observation(deadline):
                return self._result('failed', 'endpoint observation cleanup unverified')
            if differences:
                logger.error('full restoration audit failed: %r', differences)
                self._collect_incident('environment restoration audit failed', deadline=deadline)
                return self._result('failed', 'environment restoration audit failed')
            if self._exit_retention is not None and not self._exit_retention.resources_ended():
                return self._result('failed', 'exit ownership cleanup unverified')
            if coordinator.operation_fenced:
                return self._result('failed', 'late operation cannot clear recovery responsibility')
            self._register_run_artifacts(marker['run_id'], deadline)
            # A failed release/write cannot be reported as a clean stop.
            if self._activity_lock:
                self._activity_lock.release()
                self._activity_lock = None
            self._snapshot.clear_recovery(**{k: v for k, v in marker.items() if k != 'needs_recovery'})
            self._marker = dict(marker, needs_recovery=False)
            if reason:
                self._last_run_outcome = 'failed'
            return dict(self._result('stopped'), last_run_outcome=self._last_run_outcome or 'ok')
        except BaseException as exc:
            logger.exception('stop/recovery failed')
            self._collect_incident('stop/recovery failed: ' + repr(exc), deadline=deadline)
            return self._result('failed', str(exc))
        finally:
            self._finish_endpoint_observation(deadline)
            self._lock.release()

    def recover(self, coordinator):
        self._coordinator = coordinator
        marker, corrupt = self._snapshot.read()
        self._marker = marker
        # Recover diagnostic file locations only. The current state marker
        # remains the sole authority for recovery; artifacts never replay work.
        if marker and not corrupt:
            from fakenet.mcp.run_evidence import locate_run_evidence
            self._run_dir, self._active_config_path = locate_run_evidence(
                self._artifacts_root, marker)
        coordinator.restore_responsibility(marker, 'recovering')
        if os.name == 'nt' and self._artifacts_root:
            try:
                from fakenet.mcp.endpoint_observation import (
                    EndpointObservation, stop_orphan_observers, write_evidence)
                import uuid
                active_run = (marker['run_id'] if marker and not corrupt and
                              marker['needs_recovery'] and self._run_dir else None)
                stopped = stop_orphan_observers(self._artifacts_root, active_run)
                if stopped:
                    log_root = self._baseline_store.root.parent / 'logs'
                    log_root.mkdir(parents=True, exist_ok=True)
                    write_evidence(log_root / ('endpoint-orphans-%s.json' % uuid.uuid4()), stopped)
                if active_run:
                    self._endpoint_observation = EndpointObservation(self._run_dir, active_run)
            except Exception as exc:
                coordinator.restore_responsibility(marker, 'failed',
                    'endpoint observer cleanup failed: ' + repr(exc))
                return 'failed'
        if corrupt:
            coordinator.restore_responsibility(marker, 'failed', 'corrupt recovery snapshot')
            return 'failed'
        if marker is None and any(self._baseline_store.root.glob('*.json')):
            coordinator.restore_responsibility(marker, 'failed', 'missing recovery snapshot with baseline residue')
            return 'failed'
        result = self.stop(coordinator)
        coordinator.restore_responsibility(
            marker, result['state'], result.get('failure_reason'),
            last_run_outcome=result.get('last_run_outcome'))
        return result['state']

    def restart(self, coordinator, controller, config_identity):
        result = self.stop(coordinator)
        if result['state'] != 'stopped':
            return dict(result, restart_refused=True)
        time.sleep(RESTART_SETTLE_SECONDS)
        return self.start(coordinator, controller, config_identity,
                          restart_quiescence=True)

    def verify_egress(self, coordinator, controller, request, command_id):
        """Run the guest-only egress subset for one coordinator operation."""
        import json

        from fakenet.mcp.artifacts import ArtifactRegistry
        from fakenet.mcp.diagnostic_process import DiagnosticError
        from fakenet.mcp.egress_verification import (
            build_guest_result, utc_now)

        if self._fakenet is None:
            raise errors.McpError(
                errors.NOT_ALLOWED_IN_STATE,
                'guest verification requires an active managed run')
        if not self._artifacts_root or not self._run_dir:
            raise errors.McpError(
                errors.INTERNAL_ERROR,
                'guest verification artifact root unavailable')
        snapshot = coordinator.snapshot()
        if snapshot.get('state') != 'healthy':
            raise errors.McpError(
                errors.NOT_ALLOWED_IN_STATE,
                'guest verification requires a healthy current run')
        if snapshot.get('controller') != controller:
            raise errors.McpError(
                errors.CONTROLLER_CONFLICT,
                'controller does not own the current run')
        if request.get('run_id') != snapshot.get('run_id'):
            raise errors.McpError(
                errors.STATE_CONFLICT,
                'verification run_id does not match current run',
                {'current': snapshot.get('run_id'),
                 'requested': request.get('run_id')})
        verification_id = request.get('verification_id')
        if not isinstance(verification_id, str):
            raise errors.McpError(
                errors.INVALID_REQUEST,
                'verification_id is required')
        started_at = utc_now()
        try:
            live = self._fakenet.request('health', timeout=5)
        except BaseException as exc:
            raise errors.McpError(
                errors.INTERNAL_ERROR,
                'live guest health unavailable',
                {'verification_id': verification_id,
                 'reason': repr(exc)}) from exc
        live = dict(live, process_alive=self._fakenet.alive(),
                    identity=self._fakenet.identity)
        budget = request.get('budget') if isinstance(
            request.get('budget'), dict) else {}
        guest_ms = budget.get('guest_ms', 15000)
        try:
            guest_ms = float(guest_ms)
        except (TypeError, ValueError):
            guest_ms = 15000.0
        deadline = time.monotonic() + min(15.0, max(1.0, guest_ms / 1000.0))
        payload = {
            'run_id': request['run_id'],
            'verification_id': verification_id,
            'probe_nonce': request['probe_nonce'],
            'required_control_ports': request.get(
                'required_control_ports', []),
        }
        for key in ('host_probe_pid', 'host_probe_creation',
                    'host_probe_started', 'host_probe_ended',
                    'host_probe_destination', 'host_probe_port',
                    'host_probe_source', 'host_probe_source_port',
                    'host_probe_protocol', 'guest_echo_allowed'):
            if key in request:
                payload[key] = request[key]
        try:
            child = self._diagnostic_call(
                'verify-egress-isolation', payload, deadline)
        except DiagnosticError as exc:
            raise errors.McpError(
                errors.INTERNAL_ERROR,
                'guest verification diagnostic failed',
                {'verification_id': verification_id,
                 'lifecycle': 'failed',
                 'diagnostic': self._diagnostics.last}) from exc
        evidence_dir = self._run_dir / 'egress-verification' / verification_id
        evidence_dir.mkdir(parents=True, exist_ok=True)
        live_path = evidence_dir / 'live-health.json'
        raw = (json.dumps(live, ensure_ascii=False, sort_keys=True,
                          indent=2) + '\n').encode('utf-8')
        if live_path.exists():
            if live_path.is_symlink() or not live_path.is_file():
                raise errors.McpError(
                    errors.INTERNAL_ERROR,
                    'live health evidence path is not a plain file')
            raw = live_path.read_bytes()
        else:
            with live_path.open('xb') as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
        live_evidence = {'path': str(live_path),
                         'sha256': hashlib.sha256(raw).hexdigest(),
                         'size': len(raw)}
        result = build_guest_result(
            command_id=command_id, request=request, snapshot=snapshot,
            health=live, child=child, started_at=started_at,
            live_evidence=live_evidence)
        try:
            artifact = ArtifactRegistry(
                self._artifacts_root).publish_verification(
                    request['run_id'], verification_id, result)
        except BaseException as exc:
            raise errors.McpError(
                errors.INTERNAL_ERROR,
                'guest verification artifact publication failed',
                {'verification_id': verification_id,
                 'reason': repr(exc)}) from exc
        result['artifact'] = artifact
        return {'changed': False, 'verification': result}

    def _diagnostic_call(self, operation, payload, deadline):
        # Condition.wait releases *all* levels of the lifecycle RLock while
        # the owned child does I/O. The accepted coordinator operation keeps
        # mutation serialization; read-only health/state use memory.
        with self._exit_condition:
            def wait(done, end):
                while not done.is_set() and time.monotonic() < end:
                    self._exit_condition.wait(min(.05, max(0, end-time.monotonic())))
            return self._diagnostics.call(operation, payload, deadline, wait=wait)

    def _register_run_artifacts(self, run_id, deadline=None):
        if self._artifacts_root and self._run_dir:
            return self._diagnostic_call('register-artifacts', dict(run_id=run_id), min(deadline or float('inf'), time.monotonic()+60))

    def _collect_incident(self, reason, deadline=None):
        try:
            return self._collect_incident_impl(reason, deadline)
        except BaseException as exc:
            self._health_cache['incident_error'] = repr(exc)
            logger.exception('incident preparation failed; continuing cleanup')

    def _collect_incident_impl(self, reason, deadline=None):
        if not self._artifacts_root or not self._marker:
            return
        deadline = min(deadline or float('inf'), time.monotonic() + 180)
        child, retained = self._fakenet, self._exit_retention
        if child is not None and not getattr(child, 'initialized', True):
            self._last_managed_process = dict(identity=child.identity,
                initialization_error=child.failure, cleanup_errors=list(child.cleanup_errors))
            child = None
        exit_report = None
        # A grace-timeout reason means the tree is being torn down now and
        # the owner dump lands within the retention window; awaiting it here
        # lets the incident consume the verified dump as precollected exit
        # evidence instead of failing on an already-dead dump target.
        grace_timeout = ('did not exit' in reason.lower() or 'timeout' in reason.lower())
        if retained is not None and (child is None or not child.alive() or
                                     retained.deadline is not None or grace_timeout):
            # window (60s) plus the owner's bounded finalization budget
            exit_report = self._await_exit_evidence(min(deadline, time.monotonic()+120))
        stacks = None
        if child:
            try:
                stacks = child.request('stacks', timeout=1)['stacks']
            except BaseException:
                pass
        managed = (dict(identity=dict(child.identity), exit_code=child.job.poll(), job_members=child.job.members())
                   if child else dict(self._last_managed_process or {}))
        same_prior_failure = (self._completed_failure_evidence ==
                              (self._marker['run_id'], (managed or {}).get('identity'), reason))
        if (child and managed['exit_code'] is not None and not managed['job_members']
                and same_prior_failure):
            return
        from fakenet.mcp.service_stop import process_identity
        target = None
        if child:
            members = managed['job_members']
            pid = child.pid if child.alive() else (members[0] if members else None)
            if pid:
                target = dict(role='managed', identity=process_identity(pid))
        if (reason == 'environment restoration audit failed' and child is None and
                managed.get('exit_code') is not None and managed.get('job_members') == []):
            target = dict(role='supervisor', identity=process_identity(os.getpid()))
        import uuid
        request = dict(run_id=self._marker['run_id'], config_sha256=self._marker['config_sha256'],
                       reason=reason, live_stacks=stacks, last_stacks=self._last_managed_stacks,
                       timeline=self._coordinator.events(500), final_filter=self._last_final_filter,
                       managed=managed, dump_target=target, exit_report=exit_report,
                       token=str(uuid.uuid4()))
        summary = self._diagnostic_call('incident-prepare', request, deadline)
        # The tree may exit while the bounded preparation task runs. Recheck
        # the managed Job at the actual collection boundary, not just when
        # stop first observes its missing response. A complete prior pack for
        # the same failure then suppresses a duplicate collection.
        if (child and child.job.poll() is not None and not child.job.members()
                and same_prior_failure):
            logger.warning('same failure already fully captured; Job exited during incident preparation: %s', reason)
            self._diagnostic_call('incident-collect',
                                  dict(run_id=request['run_id'], staging=request['token'], abort=True),
                                  min(deadline, time.monotonic() + 10))
            return
        report = self._diagnostic_call('incident-collect',
                                       dict(run_id=request['run_id'], staging=request['token']),
                                       deadline)
        if child and report.get('complete') and report.get('has_dump'):
            self._completed_failure_evidence = (self._marker['run_id'], dict(child.identity), reason)
        self._health_cache['incident_path'] = report['incident_path']

    def _inject_exclusion(self, instance):
        """Inject the control-link exclusion keys into the parsed diverter
        config; validity of ip/port is enforced fail-closed by the diverter
        (windows.py build_control_link_exclusion_clause).  Empty values
        leave the filter byte-identical (regression-safe).

        CHK-038: a config that carries its OWN ControlLinkExcludeIp/Port
        is validated HERE, at the layer that feeds the filter builder —
        invalid protection parameters refuse the start (FB-002) instead
        of being silently overwritten. Valid custom ports merge into the
        exclusion list; the service control address stays authoritative
        (the control link must never lose its own exclusion)."""
        own_ip = str(instance.diverter_config.get(
            'ControlLinkExcludeIp', '') or '').strip()
        own_port = str(instance.diverter_config.get(
            'ControlLinkExcludePort', '') or '').strip()
        ports = str(self._exclusion.get('port', '') or '')
        if own_ip or own_port:
            from fakenet.mcp.controlfilter import \
                build_control_link_exclusion_clause
            try:
                build_control_link_exclusion_clause(
                    own_ip or self._exclusion.get('ip', ''),
                    own_port or ports)
            except Exception as exc:  # noqa: BLE001 - fail closed
                raise SupervisorStartError(
                    'invalid protection parameters in config '
                    '(ControlLinkExcludeIp/Port): %s' % exc)
            if own_port:
                merged = {item for item in
                          ports.split(',') + own_port.split(',')
                          if item}
                ports = ','.join(sorted(merged))
            if own_ip and own_ip != self._exclusion.get('ip', ''):
                logger.warning(
                    'config ControlLinkExcludeIp %s overridden by the '
                    'service control address %s', own_ip,
                    self._exclusion.get('ip', ''))
        instance.diverter_config['ControlLinkExcludeIp'] = \
            self._exclusion.get('ip', '')
        instance.diverter_config['ControlLinkExcludePort'] = ports



def perform_startup_recovery(snapshot, baseline_store, coordinator):
    """Compatibility call shape for isolated recovery-unit checks."""
    marker, corrupt = snapshot.read()
    if corrupt or (marker is None and any(baseline_store.root.glob('*.json'))):
        coordinator._failure_reason = 'snapshot corrupt/missing with residue'
        return 'failed'
    if not marker or not marker['needs_recovery']:
        return 'stopped'
    if not marker['run_id'] or baseline_store is None:
        coordinator._failure_reason = 'recovery identity/baseline missing'
        return 'failed'
    if baseline_store.full_audit_diff(marker['run_id']):
        coordinator._failure_reason = 'environment differs from baseline'
        return 'failed'
    snapshot.clear_recovery(**{k:v for k,v in marker.items() if k != 'needs_recovery'})
    return 'stopped'
