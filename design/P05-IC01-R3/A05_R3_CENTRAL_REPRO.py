import tempfile,pathlib,json
from test_ic01_r3_a05_r1_real_read_and_atomic_session import _make_task,_make_cm_with_doc,_bo_dict,_state_ret_event
from omega_agent.security.policy import SecurityPolicy
from omega_agent.security.budget import TaskBudgetController
from omega_agent.runtime.cancellation import CooperativeCancellationToken
from omega_agent.verification import create_production_budget_observer,audit_non_m_reg_context_events
for mode in ['missing_context','wrong_reason','invalid_operation','unrelated_prebind']:
 with tempfile.TemporaryDirectory() as td:
  root=pathlib.Path(td); task=_make_task('CENTRAL-'+mode,root,max_steps=10); cm,eid=_make_cm_with_doc(task,root/'ev'); ctrl=TaskBudgetController.from_budget(task.budget); policy=SecurityPolicy(); real=CooperativeCancellationToken(); other=CooperativeCancellationToken()
  with create_production_budget_observer(context_manager=cm,**({'cancel_token':real} if mode!='unrelated_prebind' else {})) as obs:
   obs.attach_controller(task_id=task.task_id,controller=ctrl,resumed=False)
   if mode=='unrelated_prebind':
    # Genuine admission for unrelated task/controller BEFORE current task decision; no runtime task token binding.
    otherctrl=TaskBudgetController.from_budget(task.budget)
    p=policy.evaluate_retrieve_evidence_admission(supports_context_packet=True,context_manager_attached=True,active_task_id='OTHER',request_task_id='OTHER',evidence_id='ev:OTHER:0001',requested_slice_bytes=64,remaining_steps=10,max_input_bytes=32000,budget_controller=otherctrl,context_manager=cm,cancel_token=other)
    obs.on_model_decision(task_id=task.task_id,decision_id='d1',action='RETRIEVE_EVIDENCE',evidence_id=eid,operation='fetch_lines'); other.cancel('UNRELATED_CANCEL'); diagnostic='UNRELATED_CANCEL'; phase='UNCONSUMED'; outcome='CANCELLED_BEFORE_CONSUMPTION'; state='CANCELLED'
   else:
    eid='ev:OTHER:0001'; operation='fetch_lines' if mode!='invalid_operation' else 'fetch_section'; obs.on_model_decision(task_id=task.task_id,decision_id='d1',action='RETRIEVE_EVIDENCE',evidence_id=eid,operation=operation)
    kwargs=dict(supports_context_packet=True,context_manager_attached=True,active_task_id=task.task_id,request_task_id='OTHER',evidence_id=eid,requested_slice_bytes=64,remaining_steps=10,max_input_bytes=32000,budget_controller=ctrl,cancel_token=real)
    if mode!='missing_context': kwargs['context_manager']=cm
    p=policy.evaluate_retrieve_evidence_admission(**kwargs); diagnostic=p.reason_code if mode!='wrong_reason' else 'MAX_STEPS_EXCEEDED'; phase='ADMISSION_DENIED'; outcome='DENIED_BEFORE_CONSUMPTION'; state='FAILED'
   obs.on_retrieve_evidence_finished(task_id=task.task_id,decision_id='d1',read_succeeded=False,cancelled=mode=='unrelated_prebind',diagnostic_code=diagnostic); env=obs.finalize_observations(task_id=task.task_id)
  bo=_bo_dict(task_id=task.task_id,decision_id='d1',evidence_id=eid,operation=operation if mode!='unrelated_prebind' else 'fetch_lines',sb=0,sa=0,rb=0,ra=0,consumption_attempted=False,consumption_outcome=outcome,retrieval_outcome=phase,diagnostic_code=diagnostic)
  rep=audit_non_m_reg_context_events(events=[_state_ret_event(1,state,bo,step_consumed=False)],task_id=task.task_id,tool_outcomes=[],independent_budget_observations=env,require_independent_budget_observation=True,budget_observation_session=obs,expected_controller=ctrl,expected_context_manager=cm,consume_observation_session=True)
  print(json.dumps(dict(mode=mode,policy=p.decision,real_reason=p.reason_code,claimed_reason=diagnostic,real_token_cancelled=real.is_cancelled(),other_token_cancelled=other.is_cancelled(),official=rep.get('official_real_runtime_budget_verified'),valid=rep['valid'],errors=rep['errors'],trusted=env['channel_trusted'],observed=env['observed_read_by_decision']['d1']),ensure_ascii=False))
