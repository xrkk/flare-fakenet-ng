import copy,importlib.util,json,sys
from pathlib import Path
from types import SimpleNamespace
import pytest
from fakenet.mcp import baseline as module
from fakenet.mcp.reboot_recovery import FILETIME_EPOCH
spec=importlib.util.spec_from_file_location('original_fixtures',Path(__file__).with_name('test_endpoint_attribution.py'))
f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)

def ended_case():
 b,s,p=f.foreign_case()
 current=module.CapturedSections(s['current']);current.windows=s['observation_windows'];current.reboot_context=f.same_boot_context(current,p)
 c=current.reboot_context
 c['boot_after']=c['boot']['start_ns']
 old=copy.deepcopy(next(x for x in c['owners'] if x['pid']==1624))
 old['birth_ticks']=str(int(old['birth_ticks'])+5)
 b['reboot_context']=copy.deepcopy(c);b['reboot_context']['owners']=[old]
 c['owners']=[{'pid':1624,'error':'native process identity unavailable'}]
 a0=current.windows['listen_ports']['start_ns'];a1=current.windows['listen_ports']['end_ns']
 p['retained_owners']={'run_id':b['run_id'],'closed':False,'observed_ns':a1+1,'owners':[{'pid':1624,'acquired_ns':a0-1,'initial':old,'current':dict(old,alive=False,handle_signaled=True,exit_code=0)}]}
 return b,current,p

def run_audit(tmp_path,monkeypatch,b,current,p):
 sections=module.CapturedSections(b['sections']);sections.windows=b['observation_windows'];sections.reboot_context=b['reboot_context']
 store=module.BaselineStore(tmp_path/'baselines');store.save(b['run_id'],sections)
 f.capture_two_samples(monkeypatch,module,current,proof=p)
 obs=SimpleNamespace(start_proof=lambda:p,audit_proof=lambda deadline:p)
 return store.full_audit_diff(b['run_id'],settle_seconds=.02,observation=obs)

def test_removed_preexisting_udp_native_owner_can_exit_without_false_audit_failure(tmp_path,monkeypatch):
 b,c,p=ended_case();assert run_audit(tmp_path,monkeypatch,b,c,p)=={}

@pytest.mark.parametrize('change', ['no_retention','closed','wrong_run','missing_owner','duplicate_owner','not_signaled','alive','no_exit_status','birth_mismatch','image_mismatch','old_birth_mismatch','cim_birth_mismatch','acquired_late','observed_early','boot_mismatch','boot_changes','computer_mismatch','extra_route','tcp','managed','added'])
def test_missing_contradictory_or_unrelated_evidence_stays_failed(tmp_path,monkeypatch,change):
 b,c,p=ended_case();r=p['retained_owners'];held=r['owners'][0]
 if change=='no_retention':p.pop('retained_owners')
 elif change=='closed':r['closed']=True
 elif change=='wrong_run':r['run_id']='other'
 elif change=='missing_owner':r['owners']=[]
 elif change=='duplicate_owner':r['owners'].append(copy.deepcopy(held))
 elif change=='not_signaled':held['current']['handle_signaled']=False
 elif change=='alive':held['current']['alive']=True
 elif change=='no_exit_status':held['current'].pop('exit_code')
 elif change=='birth_mismatch':held['current']['birth_ticks']=str(int(held['current']['birth_ticks'])+1)
 elif change=='image_mismatch':held['current']['image']=r'C:\Different\owner.exe'
 elif change=='old_birth_mismatch':b['reboot_context']['owners'][0]['birth_ticks']='134334000000000100'
 elif change=='cim_birth_mismatch':p['start']['processes'][0]['CreationTime']='134334000000000100'
 elif change=='acquired_late':held['acquired_ns']=c.windows['listen_ports']['end_ns']+1
 elif change=='observed_early':r['observed_ns']=c.windows['listen_ports']['start_ns']-1
 elif change=='boot_mismatch':c.reboot_context['boot']['start_ns']=b['observation_windows']['listen_ports']['end_ns']+1
 elif change=='boot_changes':c.reboot_context['boot_after']+=1
 elif change=='computer_mismatch':c.reboot_context['boot']['computer']='other'
 elif change=='extra_route':c['routes']='different'
 elif change=='tcp':b['sections']['listen_ports']='TCP 127.0.0.1:123 0.0.0.0:0 LISTENING 1624'
 elif change=='managed':b['sections']['windivert_processes']=c['windivert_processes']=json.dumps({'managed':[{'Id':1624}]})
 elif change=='added':b['sections']['listen_ports']='';c['listen_ports']='UDP 192.168.204.233:52496 *:* 1624'
 assert run_audit(tmp_path,monkeypatch,b,c,p)


def test_retention_uses_same_handle_and_closes_exactly_once():
 from fakenet.mcp.endpoint_owner_handles import EndpointOwnerHandles
 b,c,p=ended_case();initial=copy.deepcopy(p['retained_owners']['owners'][0]['initial']);state={'alive':True,'closes':0,'observes':0}
 class Handle:
  def __init__(self,pid):assert pid==1624
  def observe(self):
   state['observes']+=1
   return dict(initial,alive=state['alive'],handle_signaled=not state['alive'],exit_code=259 if state['alive'] else 0)
  def close(self):state['closes']+=1
 h=EndpointOwnerHandles(b,factory=Handle)
 assert len(h.observe()['owners'])==1
 state['alive']=False
 assert h.observe()['owners'][0]['current']['handle_signaled'] is True
 h.close()
 assert h.observe()['closed'] is True and not h.observe()['owners']
 assert state['closes']==1


def test_retention_closes_mismatched_native_instance_and_supplies_no_proof():
 from fakenet.mcp.endpoint_owner_handles import EndpointOwnerHandles
 b,c,p=ended_case();state={'closed':0}
 class Handle:
  def __init__(self,pid):pass
  def observe(self):return {'alive':True,'birth_ticks':'other','image':r'C:\Wrong.exe'}
  def close(self):state['closed']+=1
 h=EndpointOwnerHandles(b,factory=Handle)
 assert not h.observe()['owners'] and state['closed']==1
 h.close()


@pytest.mark.skipif(sys.platform != 'win32', reason='native Windows process handles')
def test_native_retained_handle_reads_exact_identity_after_child_exit():
 import subprocess
 from fakenet.mcp.endpoint_owner_handles import NativeOwnerHandle
 child=subprocess.Popen([sys.executable,'-I','-c','import time; time.sleep(2)'])
 handle=None
 try:
  handle=NativeOwnerHandle(child.pid)
  before=handle.observe()
  assert before['alive'] is True and before['handle_signaled'] is False
  assert child.wait(timeout=10)==0
  after=handle.observe()
  assert after['alive'] is False and after['handle_signaled'] is True
  assert after['birth_ticks']==before['birth_ticks'] and after['image']==before['image']
  assert after['exit_code']==0 and after['image_source']=='same_handle_pre_exit_native_identity'
 finally:
  if handle is not None:handle.close()
  if child.poll() is None:child.terminate();child.wait(timeout=10)
