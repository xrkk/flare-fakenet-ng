#!/usr/bin/env python3
"""Build the fakenetng-mcp Windows service candidate with the pinned Wine image.

Deterministic Docker/Wine counterpart of the P01 packaging contract
(PLAN/2026.09/2026.09.02-06 实施子方案 P01 IMP-P01-06):

1. archive one immutable source commit;
2. offline-install the MCP SDK wheel set from ``wheelhouse/`` into the
   image's Windows Python (``pip --no-index`` — a P01-verified step, not a
   v35 precedent);
3. run the ``test/mcp`` Windows-Python pytest gate;
4. freeze ``fakenetng-mcp.exe`` with PyInstaller (fakenet-mcp.spec);
5. smoke the *frozen* exe inside Wine against the 2026-07-28 contract;
6. assemble the candidate package (exe + configs + install scripts +
   manifest with candidate identity and the security-deviation note) into a
   deterministic ZIP under the requested output root.

It never touches the formal v35 GUI packaging contract.
"""

import argparse
import contextlib
import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
import sys
import xml.etree.ElementTree as ElementTree

PACKAGE_VERSION = 'p01-v1'
STAGE_DIRECTORY = 'stage'
PLAN_DOC = 'PLAN/2026.09/2026.09.02/2026.09.02-06-实施子方案-P01-可部署的MCP服务入口.md'
WINDOWS_PYTHON = r'C:\Python311\python.exe'
XVFB_SERVER_ARGS = '-screen 0 1920x1080x24'
FIXED_ZIP_TIME = (2000, 1, 1, 0, 0, 0)
MCP_SDK_PIN = 'mcp==2.1.1'
PYDIVERT_WHEEL = 'pydivert-2.1.0-py2.py3-none-any.whl'
HTTP_CONFLICT_TESTS = ('test/test_http_listener_stop.py',)
# Finite Wine-platform skip allowlist at test-node granularity. Every skip
# observed in the gate must match BOTH its nodeid and the exact pytest skip
# message recorded from the real baseline run (see
# Logs/fakenetng-mcp/builds/6118c6e0-s3to0qbu/build-validation/); any unknown
# node, unknown reason or empty reason fails the build. Module-level blanket
# permissions are deliberately not used. Wine symlink skips are native
# Windows qualification gaps, not verified negative cases.
WINE_ALLOWED_SKIPS = {
    # These guards require a real symlink. Wine may silently fail to
    # create one; exact nodes stay native qualification gaps, never passes.
    'test.test_capture_originals.CaptureOriginalsLoaderGuardTests::test_symlink_and_append_after_seal_refused':
        'symlink creation unavailable',
    'test.mcp.test_capture_originals_artifacts::test_symlinked_originals_are_rejected':
        'symlink creation unavailable',
    'test.mcp.test_capture_originals_artifacts::test_seal_symlink_is_refused_before_any_content_read':
        'symlink creation unavailable',
    'test.mcp.test_capture_originals_artifacts::test_equal_bytes_destination_symlink_rejects_group_without_reads':
        'symlink creation unavailable',
    'test.mcp.test_capture_originals_artifacts::test_plain_publication_skips_symlinked_destination_without_reading':
        'symlink creation unavailable',
    'test.mcp.test_capture_originals_artifacts::test_linked_registration_root_rejected_before_content_io[source]':
        'symlink creation unavailable',
    'test.mcp.test_capture_originals_artifacts::test_linked_registration_root_rejected_before_content_io[destination]':
        'symlink creation unavailable',
    'test.mcp.test_controlfilter_protocol::test_native_control_filter_protocol_semantics':
        'native WinDivert DLL evaluation requires Windows',
    'test.mcp.test_singleinstance::test_second_acquire_fails':
        'posix flock path tested here',
    'test.mcp.test_singleinstance::test_acquire_or_exit_exits_with_3':
        'posix flock path tested here',
    'test.mcp.test_singleinstance::test_shared_operator_mutex_conflict_reports_gui':
        'posix flock path tested here',
    'test.mcp.test_singleinstance::test_guard_holds_both_locks':
        'posix flock path tested here',
    'test.mcp.test_configstore_links::test_symlink_inside_root_rejected':
        'symlink creation unavailable',
    'test.mcp.test_configstore_links::test_symlink_edit_target_rejected':
        'symlink creation unavailable',
    'test.mcp.test_build_identity::test_symlinked_manifest_refused':
        'symlink creation unavailable',
    'test.mcp.test_formal_runtime_preparation_receipt::'
    'test_audit_inventory_refuses_symlink_dependency_even_with_same_bytes':
        'symlink creation unavailable',
    'test.mcp.test_formal_runtime_context::test_output_symlink_refused':
        'symlink creation unavailable',
    # sealing.check_index must refuse symlinks inside the evidence root
    # (test_formal_runtime_batch_audit.py:64-66); Wine cannot create a true
    # link, so the guarded test skips with the same reason — same
    # escape-prevention requirement as test_configstore_links above.
    'test.mcp.test_formal_runtime_batch_audit::'
    'test_streamed_inventory_refuses_symlinks_and_seal_requires_actual_execution':
        'symlink creation unavailable',
    'test.mcp.test_scenario_r02_regressions::'
    'test_approved_restart_refusal_from_original_bytes':
        'sealed sst-043 originals unavailable in this checkout',
    'test.mcp.test_scenario_suite::'
    'test_refusal_branch_isolated_from_actual_fault_and_healthy_run_chains':
        'historical native scenario originals are unavailable',
    'test.test_gui_configmodel::test_gbk_source_round_trip':
        'host locale is not GBK family',
    'test.test_gui_vm_acceptance::test_export_logs_collects_package_root_artifacts':
        'Wine powershell.exe stub did not execute the script',
    # Native PowerShell cases (05a3d0e): Linux hosts have no powershell.exe,
    # so these win32-only nodes report their declared skips on the host gate;
    # they stay native qualification gaps there, never passes.
    'test.test_acceptance_mcp.NativePinPrecisionTests::'
    'test_shared_helper_retains_full_identity_and_quantizes_only_cim':
        'native PowerShell API-boundary test; live service is not touched',
    'test.test_acceptance_mcp.NativeConsumerPrecisionTests::'
    'test_fixed_consumers_keep_full_identity_and_refuse_before_kill':
        'native safe API-object consumer tests',
    'test.test_acceptance_mcp.NativeLiveHealthLogTests::'
    'test_original_health_consumer_reads_while_writer_is_open':
        'native benign live-writer and byte-boundary tests',
    'test.test_acceptance_mcp.NativeLiveHealthLogTests::'
    'test_fixed_prefix_refuses_truncation_short_reads_and_changes':
        'native fixed prefix byte-boundary tests',
}


def classify_skips(skipped):
    """Return (allowed, rejected) for the observed (nodeid, message) skips.

    A skip is allowed only when BOTH the nodeid is allowlisted AND its
    message equals the exact reason recorded from the real baseline run;
    unknown nodes, mismatched or empty reasons are all rejected so the gate
    fails with the full identities instead of silently dropping them.
    """
    allowed, rejected = [], []
    for nodeid, message in skipped:
        if nodeid in WINE_ALLOWED_SKIPS and message == WINE_ALLOWED_SKIPS[nodeid]:
            allowed.append(nodeid)
        else:
            rejected.append((nodeid, message))
    return allowed, rejected


def evaluate_gate_group(group, root):
    """Evaluate one gate group's JUnit root element.

    Returns the group summary (with the full skip ledger) or raises
    RuntimeError when any failure, error or unknown skip is present.
    """
    testcases = list(root.iter('testcase'))
    failures = sum(1 for item in testcases
                   if item.find('failure') is not None)
    errors = sum(1 for item in testcases
                 if item.find('error') is not None)
    skipped = []
    for item in testcases:
        skipped_element = item.find('skipped')
        if skipped_element is not None:
            nodeid = '%s::%s' % (item.attrib.get('classname', ''),
                                 item.attrib.get('name', ''))
            skipped.append((nodeid, skipped_element.get('message', '')))
    allowed, rejected = classify_skips(skipped)
    if failures or errors or rejected:
        raise RuntimeError(
            'Windows-Python gate failed (%s): failures=%d errors=%d '
            'rejected_skips=%s' % (group, failures, errors, rejected))
    return {
        'tests': len(testcases), 'failures': failures, 'errors': errors,
        'skips': [{'nodeid': nodeid, 'message': message,
                   'allowlist_reason': WINE_ALLOWED_SKIPS[nodeid]}
                  for nodeid, message in sorted(skipped)]}
SMOKE_PORT = 39887
SMOKE_CONTROLLER = '11111111-2222-4333-8444-555555555555'
TARGET_CLIENT_IDENTITY = {
    'kind': 'ZCode desktop/CLI MCP client',
    'version': '3.10.2 (desktop), 0.16.5 (bundled CLI)',
    'config_capability': 'mcp.servers.<name> {type:http, url, headers}',
    'decisions': ['DEC-001', 'DEC-004', 'DEC-006'],
}
SECURITY_DEVIATION = (
    'Deployment accepts plaintext HTTP without TLS, bearer token, OAuth or '
    'Origin validation. This is a user-adjudicated deviation from the MCP '
    '2026-07-28 Streamable HTTP security requirements (requirement records '
    '009/010, CON-003, NON-004). It is valid only on a single-host, '
    'isolated, trusted host-only network with the firewall rule scoped to '
    'the configured host source IP. Residual risk: DNS rebinding. Do not '
    'claim full transport-security compliance.'
)


def run(command, cwd=None, capture=False, env=None):
    print('+ ' + ' '.join(str(item) for item in command), flush=True)
    started = time.monotonic()
    completed = subprocess.run(
        [str(item) for item in command], cwd=str(cwd) if cwd else None,
        env=env,
        check=True, text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.STDOUT if capture else None)
    print('Elapsed: %.3fs' % (time.monotonic() - started), flush=True)
    return completed


def captured(command, cwd=None, env=None):
    return run(command, cwd=cwd, capture=True, env=env).stdout.strip()


def wine_path(path):
    return captured(['winepath', '-w', str(Path(path).resolve())])


def wine_command(arguments):
    command = ['xvfb-run', '-a', '-s', XVFB_SERVER_ARGS,
               'wine', WINDOWS_PYTHON]
    command.extend(str(item) for item in arguments)
    return command


def wine_python(arguments, cwd=None, env=None):
    run(wine_command(arguments), cwd=cwd, env=env)


def wine_python_logged(arguments, cwd, log_path, env=None):
    command = wine_command(arguments)
    print('+ ' + ' '.join(command), flush=True)
    completed = subprocess.run(
        command, cwd=str(cwd), env=env, check=False, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    output = completed.stdout or ''
    log_path.write_text(output, encoding='utf-8')
    if completed.returncode != 0:
        tail = '\n'.join(output.splitlines()[-30:])
        raise RuntimeError(
            'Windows-Python command failed (%d); log tail:\n%s' %
            (completed.returncode, tail))
    return completed


def sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def remove_pycache(root):
    for directory in list(Path(root).rglob('__pycache__')):
        if directory.is_dir():
            shutil.rmtree(directory)


def verify_source(stage):
    required = (
        stage / 'fakenet-mcp.spec',
        stage / 'tools' / 'build_fakenetng_mcp_wine.py',
        stage / 'Build-FakeNetNgMcpPackage.sh',
        stage / 'wheelhouse' / 'mcp-2.1.1-py3-none-any.whl',
        stage / 'fakenet' / 'mcp' / '__main__.py',
        stage / 'fakenet' / 'mcp' / 'server.py',
        stage / 'fakenet' / 'mcp' / 'transportguard.py',
        stage / 'Test-ReviewedIPv4Routes.ps1',
        stage / 'Test-ProcessRedirectRoutes.ps1',
        stage / 'test' / 'process_redirect_vm' / 'RouteTargetTools.ps1',
        stage / 'test' / 'process_redirect_vm' / 'RouteResultTools.ps1',
        stage / 'test' / 'mcp' / 'test_sdk_probe.py',
    )
    for path in required:
        if not path.is_file():
            raise RuntimeError('MCP candidate source missing: %s' % path)


def offline_install_sdk(stage, build_root):
    """P01-new step: offline pip install of the SDK wheel set in Wine."""
    log = build_root / 'sdk-install.txt'
    find_links = wine_path(stage / 'wheelhouse')
    wine_python_logged(
        ['-m', 'pip', 'install', '--disable-pip-version-check',
         '--no-cache-dir', '--no-index',
         '--find-links', find_links, MCP_SDK_PIN,
         'pydivert==2.1.0'],
        stage, log)
    freeze = build_root / 'sdk-freeze.txt'
    wine_python_logged(['-m', 'pip', 'freeze'], stage, freeze)
    versions = {}
    for line in freeze.read_text(encoding='utf-8').splitlines():
        if '==' in line:
            name, _, version = line.partition('==')
            versions[name.strip().lower().replace('_', '-')] = version.strip()
    for required_pin in ('mcp', 'pydantic', 'starlette', 'uvicorn', 'anyio'):
        if required_pin not in versions:
            raise RuntimeError('SDK freeze missing %s' % required_pin)
    return versions


FORMAL_RUNTIME_PREFIX = 'test_formal_runtime_'
MCP_HOST_TESTS = (
    'test/mcp/test_host_auth_references.py',
    'test/mcp/test_host_velo_completion.py',
    'test/mcp/test_host_protocol_envelope.py',
    'test/mcp/test_host_local_fixture.py',
    'test/mcp/test_host_stdio.py', 'test/mcp/test_host_state.py',
    'test/mcp/test_running_observation.py',
    'test/mcp/test_scope_profile_integration.py',
    'test/mcp/test_host_fixture_nat_pid.py',
    'test/mcp/test_host_budget_guards.py', 'test/mcp/test_r03_regressions.py',
    'test/mcp/test_r04_integration.py',
)
HOST_ONLY_TESTS = MCP_HOST_TESTS + ('test/test_linuxnetpolicy.py', 'test/test_linux_deploy.py',
                   'test/test_linux_update.py', 'test/test_linuxrunner.py',
                   'test/test_linux_owner_rules.py',
                   'test/test_capture_checkpoint.py')
WINDOWS_SENTINELS = (
    'test/mcp/test_formal_runtime_context.py::test_explicit_context_is_readonly_and_does_not_create_output',
    'test/mcp/test_formal_runtime_context.py::test_worktree_fingerprint_cannot_replace_pinned_git_blob',
    'test/mcp/test_formal_runtime_audit.py::test_audit_guard_accepts_windows_string_argv_for_allowlisted_git',
    'test/mcp/test_formal_runtime_audit.py::test_audit_guard_allows_real_pinned_git_and_refuses_unlisted_process',
)
NATIVE_GAPS = ('WinDivert and route restoration', 'native symlink refusal',
               'Windows service installation, restart and recovery')


# These registered facility tests exercise the Linux Git workspace/process
# boundary. They are not Windows product tests merely because their catalog
# case is cross-platform. Keep this map finite and in the scope credential.
REGRESSION_HOST_REASONS = {
    'test/mcp/test_command_status.py': 'Controlled Python threads and injected lifecycle cache; Linux offline receipt',
    'test/mcp/test_capture_health.py': 'Owned unbound sockets and thread health; Linux offline receipt',
    'test/mcp/test_acceptance_evidence_writer.py': 'Owned immutable evidence-file self-test; Linux offline receipt',
    'test/mcp/test_bounded_mcp.py': 'Isolated loopback HTTP and disposable Python transport workers; Linux offline receipt',
    'test/test_acceptance_catalog.py': 'Linux-only launch refusal and current Git source inventory',
    'test/test_acceptance_mcp.py': 'Linux Git/source workspace for SDK and original-byte fixtures',
    'test/test_acceptance_native.py': 'Linux Git workspace and controlled fixture Python children',
    'test/test_acceptance_native_channels.py': 'Linux source/SDK channel substitutes; no target connection',
    'test/test_acceptance_native_oracles.py': 'Linux Git fixture workspace and original CLI children',
    'test/test_acceptance_orchestration.py': 'Linux SDK process/channel substitutes and source workspace',
    'test/test_acceptance_package.py': 'Real Git top-level required by candidate source identity fixtures',
    'test/test_acceptance_regression.py': 'Linux Git/source identity and controlled pytest child fixtures',
    'test/test_acceptance_scheduler.py': 'Linux /proc and POSIX process-group timeout ownership fixtures',
}


def regression_host_source(repo, stage, resolved):
    """Use the real committed worktree for Git-dependent host fixtures.

    A git-archive stage intentionally has no .git. Never invent a Git response
    there, or run a live tree with different bytes from the immutable stage.
    """
    repo, stage = Path(repo).resolve(), Path(stage).resolve()
    top = captured(['git', '-C', str(repo), 'rev-parse', '--show-toplevel'])
    head = captured(['git', '-C', str(repo), 'rev-parse', 'HEAD'])
    dirty = captured(['git', '-C', str(repo), 'status', '--porcelain', '--untracked-files=no'])
    if Path(top).resolve() != repo or head != resolved or dirty:
        raise RuntimeError('Regression host needs the exact committed Git worktree')
    scope = regression_scope(stage)
    if regression_scope(repo) != scope:
        raise RuntimeError('Regression host worktree differs from immutable scope')
    return {'mode': 'committed-live-worktree', 'root': str(repo), 'git_top': top,
            'source_commit': resolved, 'scope_sha256': scope['scope_sha256']}


def regression_scope(stage):
    """Read registered test inputs only; never import or collect them here.

    This is a bounded build gate, not the full functional acceptance set.
    Unsafe cases remain named gaps even when every selected test passes.
    """
    stage = Path(stage).resolve()
    catalog_path = stage / 'docs/acceptance/catalog.json'
    if catalog_path.resolve() != catalog_path or not catalog_path.is_file():
        raise RuntimeError('Regression catalog must be a regular in-tree file')
    catalog = json.loads(catalog_path.read_text(encoding='utf-8'))
    if catalog.get('schema') != 'fakenet.acceptance-catalog.v2':
        raise RuntimeError('Unsupported regression catalog schema')
    suites = catalog.get('suites')
    if not isinstance(suites, list) or not suites:
        raise RuntimeError('Missing regression suites')
    seen_suites, seen_cases, required, selected, unverified = set(), set(), [], [], []
    windows, host, source_hashes = set(), set(), {}
    for suite in suites:
        if not isinstance(suite, dict):
            raise RuntimeError('Invalid regression suite')
        suite_id = suite.get('id')
        if not isinstance(suite_id, str) or not suite_id or suite_id in seen_suites:
            raise RuntimeError('Invalid/duplicate regression suite')
        seen_suites.add(suite_id)
        cases = suite.get('cases', [])
        if not isinstance(cases, list):
            raise RuntimeError('Invalid regression cases')
        for case in cases:
            if not isinstance(case, dict):
                raise RuntimeError('Invalid regression case')
            case_id = case.get('id')
            if (not isinstance(case_id, str) or not case_id or case_id in seen_cases or
                    case.get('suite_id') != suite_id):
                raise RuntimeError('Invalid/duplicate regression case')
            seen_cases.add(case_id)
            for flag in ('required_for_full', 'excluded', 'stress'):
                if flag in case and type(case[flag]) is not bool:
                    raise RuntimeError('Invalid regression case flag')
            if (not case.get('required_for_full', True) or case.get('excluded', False) or
                    case.get('stress', False)):
                continue
            required.append(case_id)
            if case.get('adapter') != 'offline-pytest':
                unverified.append({'case_id': case_id, 'reason': 'not an offline build-gate case'})
                continue
            inputs = case.get('input')
            if not isinstance(inputs, dict) or set(inputs) not in ({'module'}, {'modules'}):
                raise RuntimeError('Ambiguous regression test input: ' + case_id)
            modules = [inputs['module']] if 'module' in inputs else inputs['modules']
            if (not isinstance(modules, list) or not modules or
                    any(not isinstance(name, str) for name in modules) or
                    len(modules) != len(set(modules))):
                raise RuntimeError('Invalid/duplicate regression test input: ' + case_id)
            for name in modules:
                path = Path(name)
                if (path.is_absolute() or path.as_posix() != name or '..' in path.parts or
                        len(path.parts) < 2 or path.parts[0] != 'test' or
                        not path.name.startswith('test_') or path.suffix != '.py' or
                        '\\' in name or '::' in name):
                    raise RuntimeError('Invalid regression test path: ' + name)
                actual = stage / path
                if actual.resolve() != actual or not actual.is_file():
                    raise RuntimeError('Missing/linked regression test: ' + name)
            if type(case.get('collection_safe')) is not bool:
                raise RuntimeError('Missing regression collection safety: ' + case_id)
            platforms = case.get('platforms')
            if (not isinstance(platforms, list) or not platforms or
                    any(x not in ('any', 'linux', 'windows') for x in platforms) or
                    len(platforms) != len(set(platforms))):
                raise RuntimeError('Unknown regression platform: ' + case_id)
            if not case['collection_safe']:
                unverified.append({'case_id': case_id, 'reason': 'collection not approved safe',
                                   'modules': sorted(modules)})
                continue
            groups = {'windows': [], 'host': []}
            for name in modules:
                filename = Path(name).name
                # These are exclusive test drivers, not the shared helpers in
                # case.sources. A source reference never becomes an executable.
                if (filename.startswith(('test_gui_', 'test_formal_runtime_', 'test_scenario_')) or
                        name.startswith('test/gui_vm/')):
                    raise RuntimeError('Excluded exclusive regression test: ' + name)
                group = ('host' if name in HOST_ONLY_TESTS or name in REGRESSION_HOST_REASONS
                         or platforms == ['linux']
                         else 'windows')
                platform = 'linux' if group == 'host' else 'windows'
                if 'any' not in platforms and platform not in platforms:
                    unverified.append({'case_id': case_id, 'module': name,
                                       'reason': 'not applicable to ' + platform + ' gate'})
                    continue
                groups[group].append(name)
                (host if group == 'host' else windows).add(name)
                source_hashes[name] = sha256(stage / name)
            if any(groups.values()):
                selected.append({'case_id': case_id,
                                 'windows': sorted(groups['windows']), 'host': sorted(groups['host'])})
    if not windows:
        raise RuntimeError('Empty regression Windows selection')
    scope = {'schema': 'fakenet.build-regression-scope.v1',
             'catalog_sha256': sha256(catalog_path), 'required_case_ids': sorted(required),
             'cases': sorted(selected, key=lambda row: row['case_id']),
             'windows': sorted(windows), 'host': sorted(host),
             'test_source_hashes': dict(sorted(source_hashes.items())),
             'host_reasons': {name: REGRESSION_HOST_REASONS.get(name, 'registered Linux-only test')
                              for name in sorted(host)},
             'unverified': unverified, 'full_functional_pass': False}
    scope['scope_sha256'] = hashlib.sha256(json.dumps(
        scope, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()
    return scope


def windows_gate_groups(stage, layer, shard=None):
    groups = {'main': gate_selection(stage, layer, shard)}
    if layer == 'regression' and not groups['main']:
        raise RuntimeError('Empty gate shard; reduce shard count')
    if layer != 'regression' and (shard is None or shard[0] == 0):
        groups['http'] = list(HTTP_CONFLICT_TESTS)
        if layer == 'core':
            groups['sentinel'] = list(WINDOWS_SENTINELS)
    return groups


def gate_selection(stage, layer, shard=None, host=False):
    if layer == 'regression':
        scope = regression_scope(stage)
        files = scope['host' if host else 'windows']
        return shard_files(files, *shard) if shard is not None and not host else files
    if layer not in ('full', 'core'):
        raise RuntimeError('Unknown build gate layer')
    if host:
        return sorted(path.relative_to(stage).as_posix() for path in
                      (stage / 'test' / 'mcp').glob('test_formal_runtime_*.py')) + [
                          'test/test_build_fakenetng_mcp_wine.py'] + list(HOST_ONLY_TESTS)
    files = gate_test_files(stage, layer)
    return shard_files(files, *shard) if shard is not None else files


def junit_node(node):
    identity, bracket, parameters = node.partition('[')
    parts = identity.split('::')
    return parts[0][:-3].replace('/', '.') + (
        '.' + '.'.join(parts[1:-1]) if len(parts) > 2 else '') + '::' + parts[-1] + bracket + parameters


def evidence_record(repo, path):
    path = Path(path).resolve()
    return {'path': path.relative_to(repo).as_posix(), 'sha256': sha256(path)}


def check_record(repo, record):
    path = repo / record['path']
    if path.resolve() != path or not path.is_relative_to(repo) or not path.is_file():
        raise RuntimeError('Invalid evidence path: %s' % path)
    if sha256(path) != record['sha256']:
        raise RuntimeError('Evidence hash mismatch: %s' % path)
    return path


def collect_and_run(stage, validation, group, selection, env, windows=True):
    command = wine_command if windows else lambda arguments: [sys.executable] + arguments
    collect_log = validation / (group + '-collection.txt')
    collected = run(command(['-m', 'pytest', '--collect-only', '-q'] + selection),
                    cwd=stage, capture=True, env=env).stdout
    collect_log.write_text(collected, encoding='utf-8')
    nodes = [junit_node(line.strip()) for line in collected.splitlines()
             if line.startswith('test/') and '::' in line]
    if not nodes or len(nodes) != len(set(nodes)):
        raise RuntimeError('Empty or duplicate collection: ' + group)
    xml = validation / (group + '.xml')
    log = validation / (group + '.txt')
    xml_argument = wine_path(xml) if windows else str(xml)
    arguments = ['-m', 'pytest', '-q', '--disable-warnings', '--capture=sys',
                 '--durations=20', '--junitxml', xml_argument] + selection
    execution_command = command(arguments)
    print('+ ' + ' '.join(execution_command), flush=True)
    started = time.monotonic()
    completed = subprocess.run(execution_command, cwd=stage, env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    log.write_text(completed.stdout or '', encoding='utf-8')
    if completed.returncode:
        raise RuntimeError('Test group failed (%d): %s' % (completed.returncode, log))
    summary = evaluate_gate_group(group, ElementTree.parse(xml).getroot())
    actual = ['%s::%s' % (case.get('classname', ''), case.get('name', ''))
              for case in ElementTree.parse(xml).getroot().iter('testcase')]
    if sorted(actual) != sorted(nodes):
        raise RuntimeError('Collection/result coverage mismatch: ' + group)
    return {'selection': selection, 'nodes': sorted(nodes), 'summary': summary,
            'command': execution_command,
            'seconds': time.monotonic() - started, 'xml_path': xml,
            'collection_path': collect_log, 'log_path': log}


def write_receipt(repo, stage, validation, resolved, image_id, layer, shard, groups, host=False):
    receipt = {'schema': 'fakenet.gate-receipt.v1', 'source_commit': resolved,
               'builder_image_id': image_id, 'layer': layer,
               'shard': list(shard) if shard is not None else None,
               'environment': 'linux-host' if host else 'wine-windows', 'groups': {}}
    if layer == 'regression':
        receipt['regression_scope'] = regression_scope(stage)
    for name, result in groups.items():
        entry = {key: value for key, value in result.items() if not key.endswith('_path')}
        for kind in ('xml', 'collection', 'log'):
            entry[kind] = evidence_record(repo, result[kind + '_path'])
        receipt['groups'][name] = entry
    path = validation / 'gate-receipt.json'
    path.write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    return path


def qualify(repo, stage, resolved, image_id, layer, count, receipt_paths, host_receipt=None):
    if not image_id.startswith('sha256:') or count < 1:
        raise RuntimeError('Explicit image identity and positive shard count required')
    if len(receipt_paths) != count or len(set(receipt_paths)) != count:
        raise RuntimeError('Missing or duplicate shard receipts')
    records, seen_shards, seen_nodes = [], set(), set()
    paths = list(receipt_paths)
    scope = regression_scope(stage) if layer == 'regression' else None
    if layer in ('core', 'regression'):
        if host_receipt is None:
            raise RuntimeError('Layer qualification requires complete Linux host regression')
        paths.append(host_receipt)
    for path in paths:
        receipt = json.loads(Path(path).read_text(encoding='utf-8'))
        if (receipt.get('schema') != 'fakenet.gate-receipt.v1' or
                receipt.get('source_commit') != resolved or
                receipt.get('builder_image_id') != image_id or receipt.get('layer') != layer):
            raise RuntimeError('Receipt source/image/layer mismatch')
        if scope is not None and receipt.get('regression_scope') != scope:
            raise RuntimeError('Regression scope/source/catalog mismatch')
        host = receipt.get('environment') == 'linux-host'
        if receipt.get('environment') not in ('linux-host', 'wine-windows'):
            raise RuntimeError('Unknown receipt execution environment')
        if host:
            if host_receipt is None or Path(path) != Path(host_receipt) or receipt.get('shard') is not None:
                raise RuntimeError('Unexpected host receipt')
            host_selection = gate_selection(stage, layer, host=True)
            if scope is not None and any(name in REGRESSION_HOST_REASONS for name in host_selection):
                identity = receipt.get('host_source')
                if (not isinstance(identity, dict) or
                        set(identity) != {'mode', 'root', 'git_top', 'source_commit', 'scope_sha256'} or
                        identity['mode'] != 'committed-live-worktree' or
                        identity['source_commit'] != resolved or
                        identity['scope_sha256'] != scope['scope_sha256'] or
                        not isinstance(identity['root'], str) or not Path(identity['root']).is_absolute() or
                        identity['git_top'] != identity['root']):
                    raise RuntimeError('Regression host committed-source identity missing or mismatched')
            expected = {'host': host_selection} if host_selection else {}
        else:
            shard = receipt.get('shard')
            if shard is None and count == 1:
                index, shard_selection = 0, None
            elif (isinstance(shard, list) and len(shard) == 2 and
                  type(shard[0]) is int and shard[1] == count and 0 <= shard[0] < count):
                index, shard_selection = shard[0], tuple(shard)
            else:
                raise RuntimeError('Invalid shard identity')
            if index in seen_shards:
                raise RuntimeError('Duplicate shard index')
            seen_shards.add(index)
            expected = windows_gate_groups(stage, layer, shard_selection)
        if set(receipt['groups']) != set(expected):
            raise RuntimeError('Missing or unexpected test groups')
        for group, selection in expected.items():
            entry = receipt['groups'][group]
            if entry['selection'] != selection:
                raise RuntimeError('Test selection mismatch')
            xml = check_record(repo, entry['xml'])
            collection = check_record(repo, entry['collection'])
            check_record(repo, entry['log'])
            collected = sorted(junit_node(line.strip()) for line in
                               collection.read_text(encoding='utf-8').splitlines()
                               if line.startswith('test/') and '::' in line)
            if scope is not None:
                # Collection bytes must cover the selected modules, not just
                # agree with a mutually shortened/foreign XML and nodes list.
                expected_modules = {name[:-3].replace('/', '.') for name in selection}
                observed_modules = set()
                for node in collected:
                    classname = node.partition('::')[0]
                    matches = [name for name in expected_modules
                               if classname == name or classname.startswith(name + '.')]
                    if len(matches) != 1:
                        raise RuntimeError('Foreign regression collection node')
                    observed_modules.add(matches[0])
                if observed_modules != expected_modules:
                    raise RuntimeError('Regression collection misses selected module')
            actual = sorted('%s::%s' % (case.get('classname', ''), case.get('name', ''))
                            for case in ElementTree.parse(xml).getroot().iter('testcase'))
            if not actual or len(actual) != len(set(actual)) or actual != collected or actual != entry['nodes']:
                raise RuntimeError('Incomplete or duplicate testcase coverage')
            summary = evaluate_gate_group(group, ElementTree.parse(xml).getroot())
            if summary != entry['summary']:
                raise RuntimeError('Receipt verdict differs from raw XML')
            if not host:
                if seen_nodes.intersection(actual):
                    raise RuntimeError('Duplicate testcase across shards')
                seen_nodes.update(actual)
        records.append(evidence_record(repo, Path(path)))
    if seen_shards != set(range(count)):
        raise RuntimeError('Incomplete shard indices')
    qualification = {'schema': 'fakenet.build-qualification.v1', 'source_commit': resolved,
                     'builder_image_id': image_id, 'layer': layer, 'shard_count': count,
                     'receipts': records, 'host_receipt': evidence_record(repo, Path(host_receipt))
                     if layer in ('core', 'regression') else None, 'verdict': 'PARTIAL',
                     'build_gate': 'PASS', 'native_gaps': list(NATIVE_GAPS)}
    if scope is not None:
        qualification['regression_scope'] = scope
    return qualification


def validate_qualification(repo, stage, resolved, image_id, layer, path, expected_sha):
    if not path or not expected_sha or sha256(Path(path)) != expected_sha:
        raise RuntimeError('Package-only requires a pinned qualification credential')
    supplied = json.loads(Path(path).read_text(encoding='utf-8'))
    records = supplied.get('receipts', [])
    receipt_paths = [check_record(repo, row) for row in records]
    host = supplied.get('host_receipt')
    host_path = check_record(repo, host) if host else None
    wine_paths = [path for path in receipt_paths if path != host_path]
    expected = qualify(repo, stage, resolved, image_id, layer,
                       supplied['shard_count'], wine_paths, host_path)
    if supplied != expected:
        raise RuntimeError('Qualification credential does not match verified evidence')
    return expected


def gate_test_files(stage, layer):
    """Deterministically list the gate's test files for a layer.

    ``core`` excludes the formal_runtime acceptance family (it is covered by
    the fast Linux run and by Windows sentinel shards); ``full`` keeps
    everything. Files are sorted so shard assignment is reproducible.
    """
    if layer == 'regression':
        return regression_scope(stage)['windows']
    if layer not in ('full', 'core'):
        raise RuntimeError('Unknown build gate layer')
    files = sorted(path.relative_to(stage).as_posix()
                   for path in (stage / 'test').rglob('test_*.py')
                   if path.name != 'test_http_listener_stop.py' and
                   path.relative_to(stage).as_posix() not in MCP_HOST_TESTS)
    if layer == 'core':
        files = [f for f in files if not Path(f).name.startswith(FORMAL_RUNTIME_PREFIX)
                 and f not in HOST_ONLY_TESTS]
    return files


def shard_files(files, index, count):
    """Round-robin shard assignment; adjacent (same-family) files spread
    across shards, which balances the slow formal_runtime files."""
    return [f for position, f in enumerate(files) if position % count == index]


def merge_gate_xml(xml_paths):
    """Merge shard JUnit XMLs into two roots: (main, http).

    Every testcase element is reparented unchanged; evaluation happens on the
    merged documents so skip/failure semantics stay identical to a single
    serial run.
    """
    main = ElementTree.Element('testsuite')
    http = ElementTree.Element('testsuite')
    for path in xml_paths:
        root = ElementTree.parse(path).getroot()
        target = http if 'http' in Path(path).name else main
        for case in root.iter('testcase'):
            target.append(case)
    return main, http


def run_windows_test_gate(stage, build_root, shard=None, layer='full',
                          repo=None, resolved=None, image_id=None):
    """Full-repo Windows-Python regression (the candidate touches shared
    diverter code), grouped like the formal v35 gate: the port-owning HTTP
    group runs isolated, everything else in the main pass.

    ``shard=(index, count)`` restricts the main group to a deterministic
    file shard; shard 0 also runs the HTTP group. ``layer='core'`` excludes
    the formal_runtime acceptance family from the main group."""
    validation = build_root / 'build-validation'
    validation.mkdir(parents=True, exist_ok=True)
    wheel = stage / 'wheelhouse' / PYDIVERT_WHEEL
    if not wheel.is_file():
        raise RuntimeError('fixed pydivert wheel is missing from archive')
    pydivert_root = build_root / 'pydivert21'
    pydivert_root.mkdir(exist_ok=True)
    with zipfile.ZipFile(wheel) as archive:
        archive.extractall(pydivert_root)
    pydivert_windows = wine_path(pydivert_root).replace('\\', '/').lower()
    pydivert_prefix = pydivert_windows.rstrip('/') + '/'
    env = os.environ.copy()
    env['PYTHONPATH'] = pydivert_prefix
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    env['PYTHONIOENCODING'] = 'utf-8'
    # Windows Python defaults text decoding to the cp1252 locale, which
    # breaks fixtures that read UTF-8 sources with the platform default;
    # UTF-8 mode keeps the gate aligned with the Unix default.
    env['PYTHONUTF8'] = '1'

    selections = windows_gate_groups(stage, layer, shard)
    groups = {name: collect_and_run(stage, validation, name, selection, env)
              for name, selection in selections.items()}
    receipt = write_receipt(repo, stage, validation, resolved, image_id, layer, shard, groups)
    result = {'verdict': 'PASS', 'shard': shard, 'layer': layer,
              'groups': {name: result['summary'] for name, result in groups.items()},
              'receipt': evidence_record(repo, receipt)}
    if layer == 'regression':
        result['regression_scope'] = regression_scope(stage)
    return result


def smoke_frozen_exe(onedir, build_root):
    """Start the frozen exe (debug mode) in Wine and probe the contract."""
    exe = onedir / 'fakenetng-mcp.exe'
    if not exe.is_file() or exe.read_bytes()[:2] != b'MZ':
        raise RuntimeError('frozen exe missing: %s' % exe)
    programdata = build_root / 'smoke-programdata'
    config_dir = programdata / 'FakeNet-NG-MCP' / 'configs'
    config_dir.mkdir(parents=True, exist_ok=True)
    (config_dir / 'service.json').write_text(json.dumps({
        'listen_ip': '127.0.0.1',
        'listen_port': SMOKE_PORT,
        'allowed_host_ips': ['127.0.0.1'],
        'log_level': 'INFO',
        'allow_legacy_protocol': True,
    }), encoding='utf-8')

    env = os.environ.copy()
    env['FAKENETNG_MCP_PROGRAMDATA'] = wine_path(programdata)
    env['PYTHONIOENCODING'] = 'utf-8'
    log_path = build_root / 'smoke-exe.txt'
    output_chunks = []

    process = subprocess.Popen(
        ['xvfb-run', '-a', '-s', XVFB_SERVER_ARGS, 'wine',
         wine_path(exe), 'debug'],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL, env=env, text=True)

    def _drain():
        for line in process.stdout:
            output_chunks.append(line)

    reader = threading.Thread(target=_drain, daemon=True)
    reader.start()

    def _flush_log():
        log_path.write_text(''.join(output_chunks), encoding='utf-8')

    try:
        base = 'http://127.0.0.1:%d/mcp' % SMOKE_PORT
        envelope = {
            'io.modelcontextprotocol/protocolVersion': '2026-07-28',
            'io.modelcontextprotocol/clientInfo': {'name': 'builder',
                                                   'version': '0'},
            'io.modelcontextprotocol/clientCapabilities': {},
        }
        body = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                'params': {'name': 'ping', 'arguments': {},
                           '_meta': envelope}}
        full_headers = {
            'Content-Type': 'application/json',
            'Accept': 'application/json, text/event-stream',
            'MCP-Protocol-Version': '2026-07-28',
            'Mcp-Method': 'tools/call',
            'Mcp-Name': 'ping',
            'X-FakeNet-Controller-ID': SMOKE_CONTROLLER,
        }

        def post(payload, headers, timeout=10):
            request = urllib.request.Request(
                base, data=json.dumps(payload).encode('utf-8'),
                method='POST', headers=headers)
            try:
                with urllib.request.urlopen(request, timeout=timeout) as r:
                    return r.status, r.read().decode('utf-8', 'replace')
            except urllib.error.HTTPError as error:
                return error.code, error.read().decode('utf-8', 'replace')

        def wait_ready(deadline_s=90.0):
            deadline = time.time() + deadline_s
            probe = {'jsonrpc': '2.0', 'id': 0, 'method': 'server/discover',
                     'params': {'_meta': envelope}}
            headers = dict(full_headers)
            headers.pop('Mcp-Name')
            headers['Mcp-Method'] = 'server/discover'
            while time.time() < deadline:
                try:
                    status, text = post(probe, headers, timeout=3)
                    if status == 200:
                        return text
                except (urllib.error.URLError, OSError):
                    pass
                time.sleep(1.0)
            _flush_log()
            log_tail = '\n'.join(''.join(output_chunks).splitlines()[-40:])
            raise RuntimeError('frozen exe smoke: service never became '
                               'ready; exe log tail:\n%s' % log_tail)

        def parse_tool_result(text):
            envelope = json.loads(text)
            return json.loads(envelope['result']['content'][0]['text'])

        discover_text = wait_ready()
        if '2026-07-28' not in discover_text:
            raise RuntimeError('frozen exe smoke: discover missing version')
        status, text = post(body, full_headers)
        if status != 200:
            raise RuntimeError(
                'frozen exe smoke: ping failed (%d): %s' % (status, text[:300]))
        if parse_tool_result(text)['controller_header'] != 'valid_uuid':
            raise RuntimeError('frozen exe smoke: controller header not '
                'delivered: %s' % text[:300])
        legacy_headers = {
            'Content-Type': 'application/json',
            'Accept': 'application/json, text/event-stream',
            'X-FakeNet-Controller-ID': SMOKE_CONTROLLER,
        }
        legacy_init = {'jsonrpc': '2.0', 'id': 2, 'method': 'initialize',
                       'params': {'protocolVersion': '2025-11-25',
                                  'capabilities': {},
                                  'clientInfo': {'name': 'builder-legacy',
                                                 'version': '1'}}}
        status, text = post(legacy_init, legacy_headers)
        if status != 200 or json.loads(text)['result'].get(
                'protocolVersion') != '2025-11-25':
            raise RuntimeError('frozen legacy initialize failed: %s' % text[:300])
        legacy_headers['MCP-Protocol-Version'] = '2025-11-25'
        status, text = post({'jsonrpc': '2.0', 'id': 3,
                            'method': 'tools/call',
                            'params': {'name': 'ping', 'arguments': {}}},
                           legacy_headers)
        if status != 200 or parse_tool_result(text).get(
                'controller_header') != 'valid_uuid':
            raise RuntimeError('frozen legacy tool call failed: %s' % text[:300])
        bare = {k: v for k, v in full_headers.items()
                if k != 'X-FakeNet-Controller-ID'}
        status, text = post(body, bare)
        if status != 200 or \
                parse_tool_result(text)['controller_header'] != 'missing':
            raise RuntimeError('frozen exe smoke: headerless ping unexpected: '
                               '(%d) %s' % (status, text[:200]))
        no_version = {k: v for k, v in bare.items()
                      if k != 'MCP-Protocol-Version'}
        status, text = post(body, no_version)
        if status != 400:
            raise RuntimeError('frozen exe smoke: missing-version rejection '
                               'unexpected: (%d) %s' % (status, text[:200]))
        return {'verdict': 'PASS', 'port': SMOKE_PORT,
                'log': log_path.name}
    finally:
        process.terminate()
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=15)
        reader.join(timeout=10)
        _flush_log()


def iter_package_files(stage):
    for path in sorted(Path(stage).rglob('*'), key=lambda item: str(item)):
        if not path.is_file():
            continue
        relative = path.relative_to(stage).as_posix()
        if '/Logs/' in '/' + relative + '/' or relative.startswith('Logs/'):
            continue
        yield path, relative


def write_deterministic_zip(stage, destination):
    if destination.exists():
        raise RuntimeError('Refusing to overwrite: %s' % destination)
    with zipfile.ZipFile(destination, 'x', compression=zipfile.ZIP_DEFLATED,
                         compresslevel=9) as archive:
        for path, relative in iter_package_files(stage):
            info = zipfile.ZipInfo(relative,
                                   date_time=FIXED_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o100644 & 0xFFFF) << 16
            with open(path, 'rb') as handle:
                archive.writestr(info, handle.read())


def verify_package_zip(destination, manifest):
    with zipfile.ZipFile(destination) as archive:
        files = {item.filename for item in archive.infolist()
                 if not item.is_dir()}
        expected = {row['path'] for row in manifest['files']}
        expected.add('mcp-candidate-manifest.json')
        if files != expected:
            raise RuntimeError('candidate ZIP file set differs from manifest')
        for row in manifest['files']:
            payload = archive.read(row['path'])
            if (len(payload) != int(row['size']) or
                    hashlib.sha256(payload).hexdigest() != row['sha256']):
                raise RuntimeError('candidate hash/size mismatch: %s'
                                   % row['path'])
            if archive.getinfo(row['path']).date_time != FIXED_ZIP_TIME:
                raise RuntimeError('candidate timestamp drift: %s'
                                   % row['path'])
        embedded = json.loads(
            archive.read('mcp-candidate-manifest.json').decode('utf-8'))
        if embedded != manifest:
            raise RuntimeError('embedded candidate manifest differs')
    return {
        'schema': 'fakenet.mcp-candidate-verification.v1',
        'zip_path': destination.name,
        'zip_sha256': sha256(destination),
        'verified_files': len(manifest['files']),
        'manifest_match': True,
        'size_hash_match': True,
        'verdict': 'PASS',
    }


INSTALL_PS1 = """# fakenetng-mcp installer (P01)
param(
    [Parameter(Mandatory=$true)][string]$ListenIp,
    [int]$Port = 28788,
    [Parameter(Mandatory=$true)][string]$AllowedHost,
    [int[]]$ExtraExcludePort = @()
)
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'install-fakenetng-mcp must run elevated (Administrator)'
}
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$extra = @()
foreach ($p in $ExtraExcludePort) { $extra += @('--extra-exclude-port', $p) }
& (Join-Path $root 'fakenetng-mcp.exe') install --listen-ip $ListenIp --port $Port --allowed-host $AllowedHost @extra
if ($LASTEXITCODE -ne 0) { throw "fakenetng-mcp install failed: $LASTEXITCODE" }
Write-Host 'fakenetng-mcp installed. Start it with: sc start fakenetng-mcp (or fakenetng-mcp.exe start)'
"""

UNINSTALL_PS1 = """# fakenetng-mcp uninstaller (P01)
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'uninstall-fakenetng-mcp must run elevated (Administrator)'
}
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
& (Join-Path $root 'fakenetng-mcp.exe') uninstall
if ($LASTEXITCODE -ne 0) { throw "fakenetng-mcp uninstall failed: $LASTEXITCODE" }
Write-Host 'fakenetng-mcp uninstalled.'
"""

README_SECURITY = """# fakenetng-mcp candidate — security deviation note

%s

Endpoint: /mcp (single MCP endpoint, POST only, MCP protocol 2026-07-28).
Legacy HTTP compatibility defaults to true. Set allow_legacy_protocol=false
in ProgramData/FakeNet-NG-MCP/configs/service.json for modern-only clients,
then restart the service. No separate SSE endpoint or persistent sessions
are added. Explicit existing values are preserved when loading config.
Service name: fakenetng-mcp (LocalSystem, auto start).
""" % SECURITY_DEVIATION



def build_gate_marker_dir(repo, source_commit, shard, layer):
    """Dedicated Logs directory for one gate shard run (no dist output)."""
    name = 'gate-%s' % source_commit[:8]
    if shard is not None:
        name += '-shard%dof%d' % shard
    name += '-' + layer
    path = repo / 'Logs' / 'fakenetng-mcp' / 'builds' / name
    path.mkdir(parents=True, exist_ok=True)
    return path

def build(repo, source_commit, output_root, output_directory=None,
          shard=None, layer='full', gate_only=False, package_only=False,
          image_id='', qualification=None, qualification_sha256=None, host_only=False):
    if layer == 'regression' and not (gate_only or host_only or package_only):
        raise RuntimeError('Regression packaging requires merged host/shard qualification; '
                           'use the wrapper or qualified package-only')
    resolved = captured(['git', '-C', str(repo), 'rev-parse',
                         source_commit + '^{commit}'])
    timings = {}
    output_root = Path(output_root).resolve()
    destination_dir = None if gate_only or host_only else (Path(output_directory).resolve()
                       if output_directory else next_output_directory(
                           output_root, create_root=layer != 'regression'))
    if not image_id.startswith('sha256:'):
        raise RuntimeError('Explicit builder image content ID required')
    if package_only and (not qualification or not qualification_sha256):
        raise RuntimeError('Package-only requires a pinned qualification credential')
    if destination_dir is not None and destination_dir.exists():
        raise RuntimeError('Refusing to overwrite output directory: %s' %
                           destination_dir)
    destination = destination_dir / 'fakenetng-mcp-candidate.zip' if destination_dir else None

    diagnostics_root = repo / 'Logs' / 'fakenetng-mcp' / 'builds'
    diagnostics_root.mkdir(parents=True, exist_ok=True)
    # Preserve failed and successful compilation/test evidence for attribution.
    with contextlib.nullcontext(tempfile.mkdtemp(
            prefix=resolved[:8] + '-', dir=diagnostics_root)) as tmp:
        build_root = Path(tmp)
        source_zip = build_root / 'source.zip'
        stage = build_root / STAGE_DIRECTORY
        run(['git', '-C', str(repo), 'archive', '--format=zip',
             '--output', str(source_zip), resolved])
        with zipfile.ZipFile(source_zip) as archive:
            archive.extractall(stage)
        shutil.rmtree(stage / 'dist', ignore_errors=True)
        verify_source(stage)
        if layer == 'regression':
            # Validate the registry before SDK installation, collection or
            # packaging; package-only also rejudges its original credential.
            regression_scope(stage)
            if not host_only:
                windows_gate_groups(stage, layer, shard)

        if host_only:
            validation = build_root / 'build-validation'
            validation.mkdir()
            env = os.environ.copy()
            env['PYTHONDONTWRITEBYTECODE'] = '1'
            selection = gate_selection(stage, layer, host=True)
            host_identity = None
            execution_source = stage
            if layer == 'regression' and any(name in REGRESSION_HOST_REASONS for name in selection):
                host_identity = regression_host_source(repo, stage, resolved)
                execution_source = repo
            groups = ({'host': collect_and_run(execution_source, validation, 'host', selection,
                                               env, windows=False)} if selection else {})
            # Existing cases may change cwd; verify committed source again
            # before publishing an executable-source receipt.
            if host_identity is not None:
                if regression_host_source(repo, stage, resolved) != host_identity:
                    raise RuntimeError('Regression host source changed during execution')
            receipt = write_receipt(repo, stage, validation, resolved, image_id,
                                    layer, None, groups, host=True)
            if host_identity is not None:
                value = json.loads(receipt.read_text(encoding='utf-8'))
                value['host_source'] = host_identity
                receipt.write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')
            print('Host receipt: %s' % receipt)
            return receipt
        if package_only:
            test_gate = validate_qualification(repo, stage, resolved, image_id, layer,
                                               qualification, qualification_sha256)
            validation = build_root / 'build-validation'
            validation.mkdir()
            shutil.copy2(qualification, validation / 'qualification.json')
        started = time.monotonic()
        sdk_versions = offline_install_sdk(stage, build_root)
        timings['sdk_install_seconds'] = time.monotonic() - started
        env = os.environ.copy()
        env['PYTHONDONTWRITEBYTECODE'] = '1'
        env['PYTHONIOENCODING'] = 'utf-8'

        if not package_only:
            started = time.monotonic()
            test_gate = run_windows_test_gate(stage, build_root, shard=shard, layer=layer,
                                              repo=repo, resolved=resolved, image_id=image_id)
            timings['windows_gate_seconds'] = time.monotonic() - started
        if gate_only:
            print(json.dumps({'gate': test_gate, 'build_root': str(build_root)}))
            return build_root / 'build-validation' / 'gate-receipt.json'

        stage_windows = wine_path(stage)
        work = build_root / 'work-mcp'
        work.mkdir()
        started = time.monotonic()
        wine_python(['-m', 'PyInstaller', 'fakenet-mcp.spec',
                     '--distpath', stage_windows,
                     '--workpath', wine_path(work), '--noconfirm'],
                    cwd=stage, env=env)
        timings['pyinstaller_seconds'] = time.monotonic() - started
        onedir = stage / 'fakenetng-mcp-dist'
        if not onedir.is_dir():
            raise RuntimeError('PyInstaller onedir output missing')
        started = time.monotonic()
        smoke = smoke_frozen_exe(onedir, build_root)
        role_smoke = []
        for executable, arguments, expected in (
                (onedir / 'fakenetng-mcp-managed.exe', ['install'], 2),
                (stage / 'fakenetng-mcp-exit-monitor-dist' / 'fakenetng-mcp-exit-monitor.exe', [], 3)):
            result = subprocess.run(['xvfb-run', '-a', 'wine', wine_path(executable)] + arguments,
                                    capture_output=True, text=True, timeout=30)
            role_smoke.append(dict(image=executable.name, arguments=arguments,
                                   exit_code=result.returncode, expected=expected,
                                   stdout=result.stdout, stderr=result.stderr))
            if result.returncode != expected:
                raise RuntimeError('frozen exit role boundary failed: %r' % role_smoke[-1])
        (build_root / 'exit-role-smoke.json').write_text(json.dumps(role_smoke, indent=2), encoding='utf-8')
        smoke['exit_role_boundaries'] = role_smoke
        timings['frozen_smoke_seconds'] = time.monotonic() - started

        package = stage / 'candidate-package'
        package.mkdir()
        shutil.copytree(onedir, package, dirs_exist_ok=True)
        helper = stage / 'fakenetng-mcp-exit-monitor-dist'
        if not (helper / 'fakenetng-mcp-exit-monitor.exe').is_file():
            raise RuntimeError('frozen exit monitor output missing')
        shutil.copytree(helper, package / 'exit-helper')
        shutil.copytree(stage / 'fakenet' / 'configs', package / 'configs')
        shutil.copytree(stage / 'fakenet' / 'defaultFiles',
                        package / 'defaultFiles')
        shutil.copytree(stage / 'fakenet' / 'listeners' / 'ssl_utils',
                        package / 'listeners' / 'ssl_utils')
        (package / 'install-fakenetng-mcp.ps1').write_text(
            INSTALL_PS1, encoding='utf-8-sig')
        (package / 'uninstall-fakenetng-mcp.ps1').write_text(
            UNINSTALL_PS1, encoding='utf-8-sig')
        (package / 'README-SECURITY.md').write_text(
            README_SECURITY, encoding='utf-8')
        shutil.copytree(build_root / 'build-validation',
                        package / 'build-validation')
        remove_pycache(package)

        rows = []
        for path, relative in iter_package_files(package):
            rows.append({'path': relative, 'size': path.stat().st_size,
                         'sha256': sha256(path)})
        exe_rel = 'fakenetng-mcp.exe'
        manifest = {
            'schema': 'fakenet.mcp-candidate-manifest.v1',
            'exit_evidence_backends': ['silent-process-exit-v1', 'debug-events-v1'],
            'package_version': PACKAGE_VERSION,
            'source_commit': resolved,
            'source_snapshot_mode': 'commit',
            'plan_doc': PLAN_DOC,
            'builder': 'docker-wine-windows-python',
            'builder_image_id': image_id,
            'qualification_status': 'PARTIAL',
            'qualification_sha256': qualification_sha256,
            'native_gaps': list(NATIVE_GAPS),
            'stage_timings': timings,
            'python_version': captured(wine_command(
                ['-c', 'import platform;print(platform.python_version())'])),
            'pyinstaller_version': captured(wine_command(
                ['-m', 'PyInstaller', '--version'])),
            'mcp_sdk': MCP_SDK_PIN,
            'mcp_sdk_versions': sdk_versions,
            'windows_test_gate': test_gate,
            'frozen_smoke': smoke,
            'target_client_identity': TARGET_CLIENT_IDENTITY,
            'protocol': 'MCP 2026-07-28 Streamable HTTP; legacy compatibility enabled by default',
            'allow_legacy_protocol_default': True,
            'endpoint_path': '/mcp',
            'default_port': 28788,
            'service_name': 'fakenetng-mcp',
            'security_deviation': SECURITY_DEVIATION,
            'exe_sha256': sha256(package / exe_rel),
            'built_at_utc': datetime.datetime.now(
                datetime.timezone.utc).isoformat(),
            'zip_entry_timestamp_utc': '2000-01-01T00:00:00Z',
            'files': rows,
        }
        if layer == 'regression':
            manifest['regression_scope'] = test_gate['regression_scope']
        manifest_payload = json.dumps(
            manifest, ensure_ascii=False, indent=2) + '\n'
        (package / 'mcp-candidate-manifest.json').write_text(
            manifest_payload, encoding='utf-8')

        destination_dir.mkdir(parents=True, exist_ok=False)
        write_deterministic_zip(package, destination)
        (destination_dir / 'mcp-candidate-manifest.json').write_text(
            manifest_payload, encoding='utf-8')
        verification = verify_package_zip(destination, manifest)
        (destination_dir / 'candidate-verification.json').write_text(
            json.dumps(verification, ensure_ascii=False, indent=2) + '\n',
            encoding='utf-8')

        zip_sha = verification['zip_sha256']
        candidate_id = 'mcp-c%s-%s' % (resolved[:8], zip_sha[:12])
        (destination_dir / 'candidate-id.txt').write_text(
            candidate_id + '\n', encoding='utf-8')

    print('Candidate: %s' % destination)
    print('Candidate id: %s' % candidate_id)
    print('Source commit: %s' % resolved)
    print('ZIP sha256: %s' % zip_sha)
    print('Verification: %s' % verification['verdict'])
    return destination


def next_output_directory(output_root, create_root=True):
    if create_root:
        output_root.mkdir(parents=True, exist_ok=True)
    for number in range(1, 10000):
        candidate = output_root / ('mcp-r%d' % number)
        if not candidate.exists():
            return candidate
    raise RuntimeError('no unused mcp-rN output directory remains')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--repo', default='/workspace')
    parser.add_argument('--source-commit', default='HEAD')
    parser.add_argument('--output', default='/workspace/dist')
    parser.add_argument('--output-directory')
    parser.add_argument('--gate-only', action='store_true',
                        help='run only the Windows test gate, no packaging')
    parser.add_argument('--shard-index', type=int, default=None)
    parser.add_argument('--shard-count', type=int, default=None)
    parser.add_argument('--layer', choices=('full', 'core', 'regression'), default='full')
    parser.add_argument('--package-only', action='store_true',
                        help='skip the gate (used after a green sharded gate)')
    parser.add_argument('--gate-merge', action='store_true',
                        help='host-side merge of shard XMLs plus verdict')
    parser.add_argument('--merge-dir',
                        help='directory containing windows-pytest-main-shard-*.xml and http xml')
    parser.add_argument('--builder-image-id', default=os.environ.get('BUILDER_IMAGE_ID', ''))
    parser.add_argument('--qualification')
    parser.add_argument('--qualification-sha256')
    parser.add_argument('--host-only', action='store_true')
    parser.add_argument('--receipt', action='append', default=[])
    parser.add_argument('--host-receipt')
    args = parser.parse_args()
    if args.gate_merge:
        repo = Path(args.repo).resolve()
        resolved = captured(['git', '-C', str(repo), 'rev-parse', args.source_commit + '^{commit}'])
        if captured(['git', '-C', str(repo), 'status', '--porcelain', '--untracked-files=no']):
            raise RuntimeError('Qualification requires a clean committed source tree')
        if captured(['git', '-C', str(repo), 'rev-parse', 'HEAD']) != resolved:
            raise RuntimeError('Qualification source must match the checked source tree')
        summary = qualify(repo, repo, resolved, args.builder_image_id, args.layer,
                          args.shard_count or 1, [Path(path) for path in args.receipt],
                          Path(args.host_receipt) if args.host_receipt else None)
        output = Path(args.qualification)
        with output.open('x', encoding='utf-8') as stream:
            stream.write(json.dumps(summary, indent=2) + '\n')
        print(json.dumps(summary, indent=2))
        return
    shard = None
    if args.shard_index is not None or args.shard_count is not None:
        if args.shard_index is None or args.shard_count is None:
            raise SystemExit('--shard-index and --shard-count go together')
        if args.shard_count < 1 or not 0 <= args.shard_index < args.shard_count:
            raise SystemExit('invalid shard index/count')
        shard = (args.shard_index, args.shard_count)
    if sum((args.gate_only, args.package_only, args.host_only)) > 1:
        raise SystemExit('gate-only, package-only and host-only are exclusive')
    build(Path(args.repo).resolve(), args.source_commit,
          Path(args.output).resolve(), args.output_directory,
          shard=shard, layer=args.layer,
          gate_only=args.gate_only, package_only=args.package_only,
          image_id=args.builder_image_id, qualification=args.qualification,
          qualification_sha256=args.qualification_sha256, host_only=args.host_only)


if __name__ == '__main__':
    main()
