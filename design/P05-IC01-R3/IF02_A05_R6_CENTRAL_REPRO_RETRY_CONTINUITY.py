"""Central independent probes: real public A04 TaskContract and A02 controller, no observer internals modified."""
import json,pathlib,tempfile
from test_ic01_r3_a05_r1_real_read_and_atomic_session import _make_task,_make_cm_with_doc,_bo_dict,_md_event,_success_trace_event
from omega_agent.security.budget import TaskBudgetController
from omega_agent.verification import create_production_budget_observer,audit_non_m_reg_context_events
for mode in ['same_contract_control']:
 with tempfile.TemporaryDirectory() as td:
  root=pathlib.Path(td); task=_make_task('CENTRAL-'+mode,root,max_steps=10); other=_make_task(task.task_id,root,max_steps=20)
  cm,eid=_make_cm_with_doc(task,root/'ev'); c1=TaskBudgetController.from_budget(task.budget); c2=TaskBudgetController.from_budget(other.budget if mode=='controller_contract_mismatch' else task.budget)
  prior=cm.task_contract.to_dict(); events=[]
  with create_production_budget_observer(context_manager=cm,cancel_token=None) as obs:
   obs.attach_controller(task_id=task.task_id,controller=c1,resumed=False)
   for _ in range(1):
    c1.record_tool_error(); c1.consume_retry_if_pending()
   # Actually execute one read in the first segment, preserve its nonzero baseline.
   for i in range(1, 12 if mode=='controller_contract_mismatch' else 3):
    if i==2:
     c2.steps_used=c1.steps_used; c2.retrieve_evidence_steps_used=c1.retrieve_evidence_steps_used
     obs.attach_controller(task_id=task.task_id,controller=c2,resumed=True)
     for _ in range(1):
      c2.record_tool_error(); c2.consume_retry_if_pending()
     if mode=='same_cm_contract_drift':
      cm.task_contract.budget_limits['max_steps']=20
     else: obs.bind_context_manager(context_manager=cm,resumed=True)
    ctrl=c1 if i==1 else c2; dec='d'+str(i)
    obs.on_model_decision(task_id=task.task_id,decision_id=dec,action='RETRIEVE_EVIDENCE',evidence_id=eid,operation='fetch_lines')
    ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
    sl=cm.retrieve_evidence('fetch_lines',eid,supports_context_packet=True,request_task_id=task.task_id,budget_controller=None,security_policy=None,require_budget_controller=False,max_bytes=256,start_line=1,end_line=2,decision_id=dec,emit_trace=False)
    obs.on_retrieve_evidence_finished(task_id=task.task_id,decision_id=dec,read_succeeded=True,cancelled=False)
    b=_bo_dict(task_id=task.task_id,decision_id=dec,evidence_id=eid,operation='fetch_lines',sb=i-1,sa=i,rb=i-1,ra=i,consumption_attempted=True,consumption_outcome='CONSUMED_AND_READ_OK',retrieval_outcome='SUCCESS')
    events += [_md_event(2*i-1,task.task_id,dec,'RETRIEVE_EVIDENCE',b),_success_trace_event(2*i,b,source_sha256=sl.source_sha256,excerpt_sha256=sl.excerpt_sha256,byte_length=sl.byte_count,locator=sl.locator)]
   env=obs.finalize_observations(task_id=task.task_id)
  rep=audit_non_m_reg_context_events(events=events,task_id=task.task_id,tool_outcomes=[],independent_budget_observations=env,require_independent_budget_observation=True,budget_observation_session=obs,expected_controller=c2,expected_context_manager=cm,consume_observation_session=True)
  print(json.dumps(dict(mode=mode,old_contract_max=prior['budget_limits']['max_steps'],current_contract_max=cm.task_contract.budget_limits['max_steps'],old_controller_max=c1.max_steps,new_controller_max=c2.max_steps,contract_equal=prior==cm.task_contract.to_dict(),same_cm=True,actual_wal_restore=False,old_retries=c1.retries_used,new_retries=c2.retries_used,contract_retries=task.budget.max_retries,actual_steps=c2.steps_used,actual_retrievals=c2.retrieve_evidence_steps_used,channel_trusted=env['channel_trusted'],official=rep.get('official_real_runtime_budget_verified'),valid=rep['valid'],errors=rep['errors'],violations=env['integrity_violations'])))
