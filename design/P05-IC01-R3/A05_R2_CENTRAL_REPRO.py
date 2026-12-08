import tempfile,pathlib,json
from test_ic01_r3_a05_r1_real_read_and_atomic_session import _make_task,_make_cm_with_doc,_bo_dict,_state_ret_event
from omega_agent.runtime.cancellation import CooperativeCancellationToken
from omega_agent.security.budget import TaskBudgetController
from omega_agent.verification import create_production_budget_observer,audit_non_m_reg_context_events
for mode in ['unrelated_token_unbound','unrelated_token_in_read_bound','no_admission_call']:
 with tempfile.TemporaryDirectory() as td:
  root=pathlib.Path(td); task=_make_task('CENTRAL-'+mode,root,max_steps=10); cm,eid=_make_cm_with_doc(task,root/'ev'); ctrl=TaskBudgetController.from_budget(task.budget); real=CooperativeCancellationToken(); other=CooperativeCancellationToken()
  with create_production_budget_observer(context_manager=cm,**({'cancel_token':real} if mode=='unrelated_token_in_read_bound' else {})) as obs:
   obs.attach_controller(task_id=task.task_id,controller=ctrl,resumed=False); obs.on_model_decision(task_id=task.task_id,decision_id='d1',action='RETRIEVE_EVIDENCE',evidence_id=eid,operation='fetch_lines')
   if mode=='unrelated_token_unbound':
    ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64); sl=cm.retrieve_evidence('fetch_lines',eid,supports_context_packet=True,request_task_id=task.task_id,budget_controller=None,security_policy=None,require_budget_controller=False,max_bytes=256,start_line=1,end_line=2,cancel_token=real,decision_id='d1',emit_trace=False); other.cancel('UNRELATED_CANCEL'); diagnostic='UNRELATED_CANCEL'; consumed=True; phase='POST_CONSUMPTION_READ_FAILURE'; outcome='CONSUMED_THEN_CANCELLED'; state='CANCELLED'
   elif mode=='unrelated_token_in_read_bound':
    ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64); other.cancel('UNRELATED_CANCEL');
    try: cm.retrieve_evidence('fetch_lines',eid,supports_context_packet=True,request_task_id=task.task_id,budget_controller=None,security_policy=None,require_budget_controller=False,max_bytes=256,start_line=1,end_line=2,cancel_token=other,decision_id='d1',emit_trace=False)
    except Exception as e: print('actual exception',type(e).__name__)
    diagnostic='UNRELATED_CANCEL'; consumed=True; phase='POST_CONSUMPTION_READ_FAILURE'; outcome='CONSUMED_THEN_CANCELLED'; state='CANCELLED'
   else:
    diagnostic='CROSS_TASK_EVIDENCE_DENIED'; consumed=False; phase='ADMISSION_DENIED'; outcome='DENIED_BEFORE_CONSUMPTION'; state='FAILED'
   obs.on_retrieve_evidence_finished(task_id=task.task_id,decision_id='d1',read_succeeded=False,cancelled=consumed,diagnostic_code=diagnostic); env=obs.finalize_observations(task_id=task.task_id)
  bo=_bo_dict(task_id=task.task_id,decision_id='d1',evidence_id=eid,operation='fetch_lines',sb=0,sa=int(consumed),rb=0,ra=int(consumed),consumption_attempted=consumed,consumption_outcome=outcome,retrieval_outcome=phase,diagnostic_code=diagnostic)
  rep=audit_non_m_reg_context_events(events=[_state_ret_event(1,state,bo,step_consumed=consumed)],task_id=task.task_id,tool_outcomes=[],independent_budget_observations=env,require_independent_budget_observation=True,budget_observation_session=obs,expected_controller=ctrl,expected_context_manager=cm,consume_observation_session=True)
  print(json.dumps(dict(mode=mode,actual_task_token_cancelled=real.is_cancelled(),other_token_cancelled=other.is_cancelled(),official=rep.get('official_real_runtime_budget_verified'),valid=rep['valid'],errors=rep['errors'],trusted=env['channel_trusted'],observed=env['observed_read_by_decision']['d1']),ensure_ascii=False))
