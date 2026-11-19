"""Pre-start and recovery policy fixtures, without a Windows service or VM."""
import base64
import json
import re
import time

import pytest

from fakenet.mcp import baseline


ROOT = r'C:\Program Files\FakeNetNG'
IMAGE = ROOT + r'\_internal\WinDivert64.sys'


def registration(path=IMAGE, state='Stopped'):
    return dict(Name='WinDivert1.3', PathName='\\??\\' + path, State=state, Started=state == 'Running')


def test_stopped_owned_registration_is_bound_to_bytes():
    assert baseline._managed_existing_driver({'drivers': [registration()]}, ROOT,
        lambda path: 'a'*64 if path == IMAGE else pytest.fail('wrong file')) == dict(path=IMAGE, sha256='a'*64)
    assert baseline._managed_existing_driver({'drivers': []}, ROOT, pytest.fail) is None


@pytest.mark.parametrize('row, reason', [
    (registration(r'E:\other\WinDivert64.sys'), 'different installation'),
    (registration(ROOT + r'-old\WinDivert64.sys'), 'different installation'),
    (registration(state='Running'), 'not stopped'),
])
def test_preexisting_foreign_or_live_service_is_refused_before_hashing(row, reason):
    with pytest.raises(RuntimeError, match=reason):
        baseline._managed_existing_driver({'drivers': [row]}, ROOT, pytest.fail)


def test_recovery_binds_the_original_registration_and_retains_failure(tmp_path, monkeypatch):
    value = dict(run_id='fixture', managed_driver_root=ROOT,
                 managed_existing_driver=dict(path=IMAGE, sha256='a'*64),
                 sections=dict(windivert_processes=json.dumps(dict(drivers=[registration()]))))
    commands = []
    def run(command, timeout):
        commands.append(command[-1])
        return baseline.COLLECTION_FAILED
    monkeypatch.setattr(baseline, '_run', run)
    with pytest.raises(RuntimeError, match='compensation failed'):
        baseline.BaselineStore(tmp_path)._restore_owned_drivers(value, time.monotonic()+5)
    script, = commands
    encoded = re.search(r"FromBase64String\('([^']+)'\)", script)[1]
    assert json.loads(base64.b64decode(encoded))['existing'] == value['managed_existing_driver']
    owned_recovery = script.split('foreach($d in $drivers)')[0]
    assert 'Get-FileHash' in owned_recovery and 'tasklist.exe' in owned_recovery
    assert 'registration missing or ambiguous' in owned_recovery
    assert 'sc.exe stop WinDivert1.3' in owned_recovery
    assert 'sc.exe create' not in owned_recovery and 'sc.exe delete' not in owned_recovery
