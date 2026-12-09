import pathlib,tempfile,json
from test_ic01_r3_a05_r1_real_read_and_atomic_session import _make_task,_make_cm_with_doc,_bo_dict,_state_ret_event
from omega_agent.security.budget import TaskBudgetController
from omega_agent.security.policy import SecurityPolicy
from omega_agent.runtime.cancellation import CooperativeCancellationToken
from omega_agent.verification import create_production_budget_observer,audit_non_m_reg_context_events
for mode in ['duplicate_denial','unbound_cm']:
 with tempfile.TemporaryDirectory() as td:
  root=pathlib.Path(td); task=_make_task('CENTRAL-'+mode,root,max_steps=10); cm,_=_make_cm_with_doc(task,root/'ev'); ctrl=TaskBudgetController.from_budget(task.budget); tok=CooperativeCancellationToken(); policy=SecurityPolicy(); eid='ev:OTHER:0001'
  with create_production_budget_observer(**({'context_manager':cm} if mode=='duplicate_denial' else {}),cancel_token=tok) as obs:
   obs.attach_controller(task_id=task.task_id,controller=ctrl,resumed=False);obs.on_model_decision(task_id=task.task_id,decision_id='d1',action='RETRIEVE_EVIDENCE',evidence_id=eid,operation='fetch_lines')
   reasons=[]
   for req in (['OTHER','THIRD'] if mode=='duplicate_denial' else ['OTHER']):
    p=policy.evaluate_retrieve_evidence_admission(supports_context_packet=True,context_manager_attached=True,active_task_id=task.task_id,request_task_id=req,evidence_id=eid,requested_slice_bytes=64,remaining_steps=10,max_input_bytes=32000,budget_controller=ctrl,context_manager=cm,cancel_token=tok);reasons.append(p.reason_code)
   obs.on_retrieve_evidence_finished(task_id=task.task_id,decision_id='d1',read_succeeded=False,cancelled=False,diagnostic_code=reasons[0]);env=obs.finalize_observations(task_id=task.task_id)
  b=_bo_dict(task_id=task.task_id,decision_id='d1',evidence_id=eid,operation='fetch_lines',sb=0,sa=0,rb=0,ra=0,consumption_attempted=False,consumption_outcome='DENIED_BEFORE_CONSUMPTION',retrieval_outcome='ADMISSION_DENIED',diagnostic_code=reasons[0]);rep=audit_non_m_reg_context_events(events=[_state_ret_event(1,'FAILED',b,step_consumed=False)],task_id=task.task_id,tool_outcomes=[],independent_budget_observations=env,require_independent_budget_observation=True,budget_observation_session=obs,expected_controller=ctrl,expected_context_manager=cm,consume_observation_session=True)
  print(json.dumps(dict(mode=mode,reasons=reasons,official=rep.get('official_real_runtime_budget_verified'),valid=rep['valid'],errors=rep['errors'],trusted=env['channel_trusted'],violations=env['integrity_violations'])))
