"""Central probe of retired controller calls after genuine same-process handoff; actual A02 calls, A04 reads, no observer mutation or real Runtime tool dispatch."""
import pathlib,tempfile,json,sys
from test_ic01_r3_a05_r1_real_read_and_atomic_session import _make_task,_make_cm_with_doc,_bo_dict,_md_event,_success_trace_event
from omega_agent.security.budget import TaskBudgetController
from omega_agent.verification import create_production_budget_observer,audit_non_m_reg_context_events
for mode in ('active_only','live_precheck','late_precheck','late_retry'):
 with tempfile.TemporaryDirectory() as td:
  root=pathlib.Path(td); task=_make_task('CENTRAL-R8-'+mode,root,max_steps=10); cm,eid=_make_cm_with_doc(task,root/'ev'); c1=TaskBudgetController.from_budget(task.budget); events=[]
  def read(obs,ctrl,i):
   d='d'+str(i); obs.on_model_decision(task_id=task.task_id,decision_id=d,action='RETRIEVE_EVIDENCE',evidence_id=eid,operation='fetch_lines'); ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
   sl=cm.retrieve_evidence('fetch_lines',eid,supports_context_packet=True,request_task_id=task.task_id,budget_controller=None,security_policy=None,require_budget_controller=False,max_bytes=256,start_line=1,end_line=2,decision_id=d,emit_trace=False)
   obs.on_retrieve_evidence_finished(task_id=task.task_id,decision_id=d,read_succeeded=True,cancelled=False)
   b=_bo_dict(task_id=task.task_id,decision_id=d,evidence_id=eid,operation='fetch_lines',sb=i-1,sa=i,rb=i-1,ra=i,consumption_attempted=True,consumption_outcome='CONSUMED_AND_READ_OK',retrieval_outcome='SUCCESS')
   events.extend([_md_event(2*i-1,task.task_id,d,'RETRIEVE_EVIDENCE',b),_success_trace_event(2*i,b,source_sha256=sl.source_sha256,excerpt_sha256=sl.excerpt_sha256,byte_length=sl.byte_count,locator=sl.locator)])
  with create_production_budget_observer(context_manager=cm,cancel_token=None) as obs:
   obs.attach_controller(task_id=task.task_id,controller=c1,resumed=False); read(obs,c1,1); c1.record_tool_error(); ck=c1.to_checkpoint(); ck.pop('max_retries'); c2=TaskBudgetController.from_budget(task.budget,**ck); obs.attach_controller(task_id=task.task_id,controller=c2,resumed=True); obs.bind_context_manager(context_manager=cm,resumed=True)
   old_pending=c1.pending_error_retry; active_pending=c2.pending_error_retry; old_consumed=False; granted=c1.precheck_tool_call() if mode=='live_precheck' else None; active_consumed=c2.consume_retry_if_pending(); read(obs,c2,2); env=obs.finalize_observations(task_id=task.task_id)
  if mode=='late_precheck': granted=c1.precheck_tool_call()
  if mode=='late_retry': old_consumed=c1.consume_retry_if_pending()
  rep=audit_non_m_reg_context_events(events=events,task_id=task.task_id,tool_outcomes=[],independent_budget_observations=env,require_independent_budget_observation=True,budget_observation_session=obs,expected_controller=c2,expected_context_manager=cm,consume_observation_session=True)
  print(json.dumps(dict(mode=mode,precheck_granted=granted,contract_max_retries=task.budget.max_retries,old_pending_at_handoff=old_pending,active_pending_at_handoff=active_pending,retired_retry_consumed=old_consumed,active_retry_consumed=active_consumed,actual_retry_consumptions=int(old_consumed)+int(active_consumed),retired_retries=c1.retries_used,active_retries=c2.retries_used,official=rep.get('official_real_runtime_budget_verified'),valid=rep['valid'],trusted=env['channel_trusted'],errors=rep['errors'],violations=env['integrity_violations'],profiler_clean=sys.getprofile() is None)))
