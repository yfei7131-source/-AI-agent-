import pathlib,tempfile,json
from test_ic01_r3_a05_r1_real_read_and_atomic_session import _make_task,_make_cm_with_doc,_bo_dict,_md_event,_state_ret_event
from omega_agent.security.budget import TaskBudgetController
from omega_agent.verification import create_production_budget_observer,audit_non_m_reg_context_events
for scenario in ['success_claim_failure','no_read_claim_failure','success_claim_cancel']:
    with tempfile.TemporaryDirectory() as td:
        root=pathlib.Path(td); task=_make_task('CENTRAL-'+scenario,root); cm,eid=_make_cm_with_doc(task,root/'ev'); ctrl=TaskBudgetController.from_budget(task.budget); obs=create_production_budget_observer(context_manager=cm); obs.attach_controller(task_id=task.task_id,controller=ctrl,resumed=False); obs.on_model_decision(task_id=task.task_id,decision_id='d1',action='RETRIEVE_EVIDENCE',evidence_id=eid,operation='fetch_lines'); ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
        actual_bytes=None
        if scenario!='no_read_claim_failure':
            sl=cm.retrieve_evidence('fetch_lines',eid,supports_context_packet=True,request_task_id=task.task_id,budget_controller=None,security_policy=None,require_budget_controller=False,max_bytes=256,start_line=1,end_line=2,decision_id='d1',emit_trace=False); actual_bytes=sl.byte_count
        cancel=scenario=='success_claim_cancel'; diag='USER_CANCELLED' if cancel else 'EVIDENCE_NOT_FOUND'; obs.on_retrieve_evidence_finished(task_id=task.task_id,decision_id='d1',read_succeeded=False,cancelled=cancel,diagnostic_code=diag); env=obs.finalize_observations(task_id=task.task_id)
        bo=_bo_dict(task_id=task.task_id,decision_id='d1',evidence_id=eid,operation='fetch_lines',sb=0,sa=1,rb=0,ra=1,consumption_attempted=True,consumption_outcome='CONSUMED_THEN_CANCELLED' if cancel else 'CONSUMED_BUT_READ_FAILED',retrieval_outcome='POST_CONSUMPTION_READ_FAILURE',diagnostic_code=diag)
        rep=audit_non_m_reg_context_events(events=[_md_event(1,task.task_id,'d1','RETRIEVE_EVIDENCE',bo),_state_ret_event(2,'CANCELLED' if cancel else 'FAILED',bo,step_consumed=True)],task_id=task.task_id,tool_outcomes=[],independent_budget_observations=env,require_independent_budget_observation=True,budget_observation_session=obs,expected_controller=ctrl,expected_context_manager=cm)
        print(json.dumps(dict(scenario=scenario,actual_slice_bytes=actual_bytes,channel_trusted=env['channel_trusted'],observed_read=env['observed_read_by_decision']['d1'],official=rep['official_real_runtime_budget_verified'],valid=rep['valid'],errors=rep['errors']),sort_keys=True))
