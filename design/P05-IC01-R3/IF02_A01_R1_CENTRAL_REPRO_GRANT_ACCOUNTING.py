"""Central controlled test of grant issuance/accounting contract; deterministic in-process callback, not a live-model exploit."""
import pathlib,tempfile,json,sys
from tests.p05_int01.test_09_ic01_r3_if02_a01_r1_nc21_and_time_continuity import _R1DeterministicDriver, REPO_ROOT
from omega_agent.contracts import Budget,ModelDecision,RiskTier,TaskSpec,ToolCall,VerificationReport,VerifierVerdict
from omega_agent.runtime.bootstrap import BootstrapConfig,bootstrap_runtime
from omega_agent.runtime.engine import canonical_sha256,StaleControllerAuthorityError
for mode in ('legal_control','extra_grants_same_step'):
 with tempfile.TemporaryDirectory() as td:
  root=pathlib.Path(td); ws=root/'ws'; art=root/'art'; ws.mkdir(); art.mkdir()
  task=TaskSpec(task_id='CENTRAL-GRANT-'+mode,title='grant accounting',category='C1_FILE_DATA',split='dev_public',risk_tier=RiskTier.R1_LOCAL_WRITE,goal='verify dispatch accounting',constraints=[],allowed_tools=['write_file'],sandbox_root=str(ws),sandbox_mount_mode='READ_WRITE',budget=Budget(max_steps=8,timeout_sec=60))
  info={'mode':mode,'calls':[]}
  def finish(t,o,s,b,p):
   info['before']=b.steps_used
   if mode=='extra_grants_same_step':
    rt=bundle.runtime; ep=rt.current_authority_epoch
    for i in range(2):
     call=ToolCall('extra-'+str(i),'write_file',{'path':'extra'+str(i)+'.txt','content':'test-marker\n'})
     try:
      grant=rt._issue_dispatch_authorization(task_id=t.task_id,controller=b,authority_epoch=ep,step_index=b.steps_used,call=call,canonical_args_sha256=canonical_sha256(call.arguments))
      out=rt.dispatch_bound_tool_call(call,t.category,task_id=t.task_id,controller=b,authority_epoch=ep,dispatch_authorization=grant)
      info['calls'].append({'status':out.status,'exists':(ws/('extra'+str(i)+'.txt')).exists(),'step':b.steps_used})
     except StaleControllerAuthorityError as e: info['calls'].append({'rejected':e.code})
   info['after']=b.steps_used
   return ModelDecision(action='FINISH',claimed_success=True)
  bundle=bootstrap_runtime(BootstrapConfig(task=task,artifact_dir=art,adapter=_R1DeterministicDriver([lambda *a:ModelDecision(action='TOOL_CALL',tool_call=ToolCall('normal','write_file',{'path':'normal.txt','content':'normal\n'})),finish]),repo_root=REPO_ROOT,enable_context_manager=True,enable_independent_audit=True,custom_evaluators={task.task_id:lambda *a:VerificationReport(verdict=VerifierVerdict.PASS)}))
  r=bundle.runtime.run(task); trace=bundle.state_store.read_trace(); info.update(final_steps=bundle.budget_factory.last_controller.steps_used,terminal=r.terminal_state,trace_complete=r.trace_complete,official=r.verification_details.get('official_real_runtime_budget_verified'),tier=r.verification_details.get('verification_tier'),trace_extra=[e for e in trace if 'extra-0' in json.dumps(e,default=str) or 'extra-1' in json.dumps(e,default=str)],files=sorted(p.name for p in ws.iterdir()),profiler_clean=sys.getprofile() is None)
  print(json.dumps(info,default=str))
