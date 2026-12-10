import json, pathlib,tempfile,sys
from tests.p05_int01.test_08_ic01_r3_if02_a01_lifecycle_and_official_cert import _DeterministicContextDriver, REPO_ROOT
from omega_agent.contracts import Budget,ModelDecision,RiskTier,TaskSpec,ToolCall,VerificationReport,VerifierVerdict
from omega_agent.runtime.bootstrap import BootstrapConfig,bootstrap_runtime
from omega_agent.tools.protocols import SimulatedCrashInterrupt
from omega_agent.verification.budget_observer import create_production_budget_observer
from omega_agent.runtime.engine import StaleControllerAuthorityError
for mode in ['active_control','after_crash_before_resume']:
 with tempfile.TemporaryDirectory() as td:
  root=pathlib.Path(td); ws=root/'ws'; art=root/'art'; ws.mkdir(); art.mkdir(); (ws/'data.txt').write_text('data\n')
  task=TaskSpec(task_id='CENTRAL-CRASH-GAP-'+mode,title='central lifecycle control',category='C4_FAULT_RECOVERY',split='dev_public',risk_tier=RiskTier.R1_LOCAL_WRITE,goal='verify post-crash authority gap',constraints=[],allowed_tools=['read_file','write_file'],sandbox_root=str(ws),sandbox_mount_mode='READ_WRITE',budget=Budget(max_steps=10,timeout_sec=60))
  with create_production_budget_observer() as obs:
   def do_crash(*a): raise SimulatedCrashInterrupt('CENTRAL_CRASH')
   b=bootstrap_runtime(BootstrapConfig(task=task,artifact_dir=art,adapter=_DeterministicContextDriver([lambda *a:ModelDecision(action='TOOL_CALL',tool_call=ToolCall('read-1','read_file',{'path':'data.txt'})),do_crash]),repo_root=REPO_ROOT,enable_context_manager=True,enable_independent_audit=True,budget_observer=obs,custom_evaluators={task.task_id:lambda *a:VerificationReport(verdict=VerifierVerdict.PASS)}))
   try:b.runtime.run(task)
   except SimulatedCrashInterrupt:pass
   c=b.budget_factory.last_controller; ep=b.runtime.current_authority_epoch; info={'mode':mode,'active_after_crash':b.runtime.active_controller is c,'closed_after_crash':b.runtime.authority_closed_for_finalize,'steps_before':c.steps_used}
   if mode=='after_crash_before_resume':
    try:
     out=b.runtime.dispatch_bound_tool_call(ToolCall('late-write','write_file',{'path':'late.txt','content':'central-late\n'}),task.category,task_id=task.task_id,controller=c,authority_epoch=ep,precheck_grant_epoch=ep); info['outcome']=str(out); info['rejected']=False
    except StaleControllerAuthorityError as e:info['rejected']=True;info['code']=e.code
    info['late_file_exists']=(ws/'late.txt').exists();info['steps_after']=c.steps_used
   b.runtime.adapter=_DeterministicContextDriver([lambda *a:ModelDecision(action='FINISH',claimed_success=True)])
   try:
    res=b.runtime.run(task,resume=True);info.update(terminal=res.terminal_state,trace_complete=res.trace_complete,tier=res.verification_details.get('verification_tier'),official=res.verification_details.get('official_real_runtime_budget_verified'),duplicates=res.duplicate_non_idempotent_effects,errors=res.verification_details.get('tecr_checks_failed'))
   except Exception as e:info['resume_error']=repr(e)
   trace=b.state_store.read_trace(); info['trace_events']=len(trace); info['late_call_trace_events']=[e for e in trace if 'late-write' in json.dumps(e,default=str)]; info['final_steps']=b.budget_factory.last_controller.steps_used; info['late_file_final']=(ws/'late.txt').exists(); print(json.dumps(info,default=str))
