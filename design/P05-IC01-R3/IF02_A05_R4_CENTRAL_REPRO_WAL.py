import pathlib,tempfile,json
from test_ic01_r3_a05_r1_real_read_and_atomic_session import _make_task,_make_cm_with_doc,_bo_dict,_md_event,_success_trace_event
from omega_agent.security.budget import TaskBudgetController
from omega_agent.verification import create_production_budget_observer,audit_non_m_reg_context_events
with tempfile.TemporaryDirectory() as td:
 root=pathlib.Path(td); task=_make_task('CENTRAL-WAL-AUTH',root,max_steps=10); other=_make_task(task.task_id,root,max_steps=20)
 cm1,e1=_make_cm_with_doc(task,root/'ev1'); cm2,e2=_make_cm_with_doc(other,root/'ev2',payload='different\ncontent\n'); c1=TaskBudgetController.from_budget(task.budget); c2=TaskBudgetController.from_budget(task.budget)
 with create_production_budget_observer(context_manager=cm1,cancel_token=None) as obs:
  obs.attach_controller(task_id=task.task_id,controller=c1,resumed=False)
  obs.attach_controller(task_id=task.task_id,controller=c2,resumed=True) # no WAL or actual restore
  obs.bind_context_manager(context_manager=cm2,resumed=True)
  obs.on_model_decision(task_id=task.task_id,decision_id='d1',action='RETRIEVE_EVIDENCE',evidence_id=e2,operation='fetch_lines')
  c2.consume_retrieve_evidence_step(requested_slice_bytes=64)
  sl=cm2.retrieve_evidence('fetch_lines',e2,supports_context_packet=True,request_task_id=task.task_id,budget_controller=None,security_policy=None,require_budget_controller=False,max_bytes=256,start_line=1,end_line=2,decision_id='d1',emit_trace=False)
  obs.on_retrieve_evidence_finished(task_id=task.task_id,decision_id='d1',read_succeeded=True,cancelled=False)
  env=obs.finalize_observations(task_id=task.task_id)
 b=_bo_dict(task_id=task.task_id,decision_id='d1',evidence_id=e2,operation='fetch_lines',sb=0,sa=1,rb=0,ra=1,consumption_attempted=True,consumption_outcome='CONSUMED_AND_READ_OK',retrieval_outcome='SUCCESS')
 rep=audit_non_m_reg_context_events(events=[_md_event(1,task.task_id,'d1','RETRIEVE_EVIDENCE',b),_success_trace_event(2,b,source_sha256=sl.source_sha256,excerpt_sha256=sl.excerpt_sha256,byte_length=sl.byte_count,locator=sl.locator)],task_id=task.task_id,tool_outcomes=[],independent_budget_observations=env,require_independent_budget_observation=True,budget_observation_session=obs,expected_controller=c2,expected_context_manager=cm2,consume_observation_session=True)
 print(json.dumps(dict(same_task=cm1.task_contract.task_id==cm2.task_contract.task_id,contract_equal=cm1.task_contract.to_dict()==cm2.task_contract.to_dict(),old_max=cm1.task_contract.budget_limits['max_steps'],new_max=cm2.task_contract.budget_limits['max_steps'],actual_wal_restore=False,channel_trusted=env['channel_trusted'],official=rep.get('official_real_runtime_budget_verified'),valid=rep['valid'],errors=rep['errors'],violations=env['integrity_violations'])))
