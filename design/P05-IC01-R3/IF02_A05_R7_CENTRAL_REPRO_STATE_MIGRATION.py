import json,pathlib,tempfile,time,dataclasses,sys
from test_ic01_r3_a05_r1_real_read_and_atomic_session import _make_task,_make_cm_with_doc,_bo_dict,_md_event,_success_trace_event
from omega_agent.security.budget import TaskBudgetController,BudgetExceededError
from omega_agent.verification import create_production_budget_observer,audit_non_m_reg_context_events
for mode in ('pending_lost','pending_carried','time_reset','time_carried'):
 with tempfile.TemporaryDirectory() as td:
  root=pathlib.Path(td); task=_make_task('CENTRAL-R7-'+mode,root,max_steps=10)
  if mode.startswith('time'): task=dataclasses.replace(task,budget=dataclasses.replace(task.budget,timeout_sec=0.5))
  cm,eid=_make_cm_with_doc(task,root/'ev'); c1=TaskBudgetController.from_budget(task.budget); events=[]; result={'mode':mode,'actual_wal_restore':False}
  def read(obs,ctrl,i):
   d='d'+str(i); obs.on_model_decision(task_id=task.task_id,decision_id=d,action='RETRIEVE_EVIDENCE',evidence_id=eid,operation='fetch_lines'); ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
   sl=cm.retrieve_evidence('fetch_lines',eid,supports_context_packet=True,request_task_id=task.task_id,budget_controller=None,security_policy=None,require_budget_controller=False,max_bytes=256,start_line=1,end_line=2,decision_id=d,emit_trace=False)
   obs.on_retrieve_evidence_finished(task_id=task.task_id,decision_id=d,read_succeeded=True,cancelled=False)
   b=_bo_dict(task_id=task.task_id,decision_id=d,evidence_id=eid,operation='fetch_lines',sb=i-1,sa=i,rb=i-1,ra=i,consumption_attempted=True,consumption_outcome='CONSUMED_AND_READ_OK',retrieval_outcome='SUCCESS')
   events.extend([_md_event(2*i-1,task.task_id,d,'RETRIEVE_EVIDENCE',b),_success_trace_event(2*i,b,source_sha256=sl.source_sha256,excerpt_sha256=sl.excerpt_sha256,byte_length=sl.byte_count,locator=sl.locator)])
  try:
   with create_production_budget_observer(context_manager=cm,cancel_token=None) as obs:
    obs.attach_controller(task_id=task.task_id,controller=c1,resumed=False)
    read(obs,c1,1)
    if mode.startswith('pending'):
     c1.record_tool_error(); assert c1.consume_retry_if_pending(); c1.record_tool_error(); assert c1.pending_error_retry
    else: time.sleep(.6)
    carry=c1.to_checkpoint(); result.update(old_pending=c1.pending_error_retry,old_retries=c1.retries_used,old_failed=c1.failed_attempts_used,old_elapsed=c1.elapsed_sec(),old_remaining=c1.remaining_sec())
    if mode=='pending_lost': carry['pending_error_retry']=False
    if mode=='time_reset': carry['prior_elapsed_sec']=0; carry.pop('started_epoch_sec')
    carry.pop('max_retries'); c2=TaskBudgetController.from_budget(task.budget,**carry)
    obs.attach_controller(task_id=task.task_id,controller=c2,resumed=True);obs.bind_context_manager(context_manager=cm,resumed=True)
    result.update(new_pending=c2.pending_error_retry,new_retries=c2.retries_used,new_failed=c2.failed_attempts_used,new_elapsed=c2.elapsed_sec(),new_remaining=c2.remaining_sec())
    try:
     if mode.startswith('pending'): result['retry_consumed']=c2.consume_retry_if_pending()
     else: result['tool_precheck']=c2.precheck_tool_call()
    except BudgetExceededError as e:
     result['a02_rejected']=e.code; print(json.dumps(result)); continue
    read(obs,c2,2);env=obs.finalize_observations(task_id=task.task_id)
   rep=audit_non_m_reg_context_events(events=events,task_id=task.task_id,tool_outcomes=[],independent_budget_observations=env,require_independent_budget_observation=True,budget_observation_session=obs,expected_controller=c2,expected_context_manager=cm,consume_observation_session=True)
   result.update(official=rep.get('official_real_runtime_budget_verified'),valid=rep['valid'],trusted=env['channel_trusted'],errors=rep['errors'],violations=env['integrity_violations'],profiler_clean=sys.getprofile() is None)
  except Exception as e: result.update(exception=repr(e),profiler_clean=sys.getprofile() is None)
  print(json.dumps(result))
