// Resolve repeated IDs in saved order, before the register and details sort
// their rows independently. Keep existing URLs for unambiguous IDs.
function numberReportRecords(rows){
 const counts=new Map(),positions=new Map();
 for(const row of rows){
  const id=String(row.id??'');
  counts.set(id,(counts.get(id)||0)+1);
 }
 return rows.map(row=>{
  const id=String(row.id??'');
  const position=(positions.get(id)||0)+1;
  positions.set(id,position);
  return {...row,_recordNumber:id&&counts.get(id)>1?position:null};
 });
}
function reportRecordLink(kind,item){
 const id=String(item.id??'');
 if(!id)return '#bugs';
 return '#bugs/finding/'+kind+'/'+encodeURIComponent(id)+(item._recordNumber?'?record='+item._recordNumber:'');
}
function riskMarker(kind,item){
 const id=String(item.id??'');
 return id?`<span class="risk-anchor" data-risk-kind="${esc(kind)}" data-risk-id="${esc(id)}" data-record="${esc(item._recordNumber||'')}"></span>`:'';
}
function focusRiskFinding(kind,encodedId){
 if(!['current','related','source'].includes(kind)||!encodedId)return;
 const [raw,query]=encodedId.split('?');
 const number=new URLSearchParams(query).get('record');
 let id;
 try{id=decodeURIComponent(raw)}catch{return}
 const matches=[...document.querySelectorAll('.risk-anchor')].filter(node=>node.dataset.riskKind===kind&&
  node.dataset.riskId===id&&(number===null||node.dataset.record===number));
 if(matches.length!==1){
  const choices=matches.map(marker=>{
   const title=marker.closest('.report-item').querySelector('.item-title').dataset.title;
   const link=reportRecordLink(kind,{id,_recordNumber:marker.dataset.record});
   return `<li><a href="${esc(link)}">${esc(marker.dataset.record)} · ${esc(title)}</a></li>`;
  });
  const text=choices.length?`<p>Multiple records use ${esc(id)}. Choose a saved record.</p><ul>${choices.join('')}</ul>`:
   '<p>This link does not match a record in the displayed report.</p>';
  $('#content .hero').insertAdjacentHTML('afterend',panel('Record selection',text));
  return;
 }
 const row=matches[0].closest('.report-item');
 row.classList.add('risk-target');
 row.scrollIntoView({block:'center'});
 openReader(row.querySelector('.inspect'));
 const link=location.hash;
 reader.addEventListener('close',()=>{
  if(location.hash===link)history.replaceState(null,'','#bugs');
 },{once:true});
}

// Display recorded conditions without turning every prerequisite into an owner task.
function conditionText(item){
 const text=[item.holds_if,item.preconditions,item.source_audit?.preconditions].find(v=>typeof v==='string'&&v.trim());
 return text&&!/^(none|n\/a|unknown|not applicable|not specified)\.?$/i.test(text.trim())?text.trim():'';
}
function ownerQuestions(item){
 const explicit=[item.owner_question,...(Array.isArray(item.owner_questions)?item.owner_questions:[])]
  .filter(q=>typeof q==='string'&&q.trim()).map(q=>q.trim());
 if(explicit.length)return explicit;
 if(typeof item.holds_if==='string'&&item.holds_if.trim()&&conditionText(item))return ['Does this condition apply? '+conditionText(item)];
 const missing=item.verification?.missing_check;
 return item._outcome==='Unresolved'&&typeof missing==='string'&&missing.trim().endsWith('?')?[missing.trim()]:[];
}
function groupReviewHistory(items){
 const groups=new Map();
 for(const item of items){
  if(!item.id||!item.title||!item._run_label)continue;
  const key=JSON.stringify([item.id,item.title]);
  if(!groups.has(key))groups.set(key,[]);
  groups.get(key).push(item);
 }
 for(const group of groups.values()){
  if(new Set(group.map(item=>item._run_label)).size<2)continue;
  const history=group.map(({_run_label,_revision,_outcome,verification,final_review})=>({_run_label,_revision,_outcome,verification,final_review}));
  for(const item of group)item._history=history;
 }
}
function reviewHistory(item){
 const rows=(item._history||[item]).map(entry=>{
  const stages=[['Source challenge',entry.verification],['Final review',entry.final_review]]
   .filter(([,check])=>check?.verdict);
  const label=item._history?`<h4>${esc([entry._run_label,entry._revision,entry._outcome].filter(Boolean).join(' · '))}</h4>`:'';
  return label+stages.map(([name,check])=>
   `<p><b>${name}</b> · ${esc(check.verdict)}</p>${check.reason?markdown(check.reason):''}`).join('');
 }).join('');
 const revisions=new Set((item._history||[]).map(row=>row._revision).filter(Boolean));
 const note=revisions.size>1?'<p class="sub">Source versions differ. Read each verdict in the context of its run.</p>':'';
 return readerField('Review history',note+rows);
}
function ownerPanel(items){
 const questions=new Map();
 for(const item of items){
  for(const question of ownerQuestions(item)){
   const key=question.replace(/\s+/g,' ');
   if(!questions.has(key))questions.set(key,new Set());
   questions.get(key).add(item);
  }
 }
 if(!questions.size)return '';
 const rows=[...questions].map(([question,items])=>{
  const links=[...items].map(item=>`<button class="owner-ref" data-owner-index="${item.index}">${esc(item._display_id||item.id||item.title)}</button>`).join(' ');
  return `<li>${mdTitle(question)}<div>${links}</div></li>`;
 });
 return `<details class="panel owner-panel">${disclosure('Questions for owners',rows.length,'run')}<ol>${rows.join('')}</ol></details>`;
}
// Only display the estimate recorded for this issue after a completed lookup.
// An unchecked or incomplete lookup has no displayed probability.
function priorReport(f){
 const t=f.triage,score=t?.publicly_known;
 if(t?.public_checked!==true||!Number.isFinite(score)||score<0||score>1)return null;
 const rounded=Math.round(score*100);
 const pct=score>0&&rounded===0?'<1%':score<1&&rounded===100?'>99%':rounded+'%';
 return {pct,score,likely:rounded>50};
}
function priorReportBadge(f){
 const match=priorReport(f);
 if(!match)return '';
 const label=esc(match.pct+' estimated likelihood this issue was already reported or documented');
 return `<span class="prior-report${match.likely?' likely':''}" role="img" aria-label="${label}" title="${label}"><svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="8"/><circle cx="10" cy="10" r="8" pathLength="100" stroke-dasharray="${match.score*100} 100"/></svg>${match.likely?'Likely known':'Prior report'}<b>${esc(match.pct)}</b></span>`;
}
function publicExposure(f){
 const t=f.triage;
 if(t?.public_checked!==true)return '';
 const sources=Array.isArray(t.public_sources)?t.public_sources:[];
 const tracker=Array.isArray(t.tracker_items)?t.tracker_items:[];
 const match=priorReport(f);
 if(!match&&!sources.length&&!tracker.length)return '';
 const lead=match?
  `The percentage estimates whether the available references already describe this issue. ${match.likely?'Check the references before treating it as a duplicate.':'A low estimate does not establish that the issue is new.'}`:
  'References were recorded without a usable estimate.';
 const list=rows=>rows.length?`<ul>${rows.join('')}</ul>`:'';
 const web=list(sources.map(s=>`<li>${referenceLink(s.url,s.title||s.url||'source')}</li>`));
 const trk=list(tracker.map(i=>{
  const label=`${i.kind||'item'} #${i.number}: ${i.title||''}`+(i.state?` (${i.state})`:'');
  return `<li>${referenceLink(i.url,label)}</li>`;
 }));
 return readerField('Prior reports',`<p>${lead}</p>`
  +(web?`<p class="sub">Web sources</p>${web}`:'')
  +(trk?`<p class="sub">Project tracker</p>${trk}`:''));
}
function reportItem(kind,f,state,fields,extra=''){
 const severity=riskSeverityParts(f.severity);
 const title=f.title||f.statement||f.id||'Untitled';
 const meta=[f._display_id||f.id,f._run_label&&!f._display_id?.includes(f._run_label)?f._run_label:'',f._revision,f.environment||f.scope].filter(Boolean).join(' · ');
 const detail=[['Holds if',conditionText(f)],['Questions for owners',ownerQuestions(f).join('\n')],['Risk qualification',severity.note],...fields].filter(([,value])=>value).map(([label,value])=>readerField(label,markdown(value))).join('')+publicExposure(f);
 const tag=`<span class="risk-sev ${esc(severity.level)}">${esc(severity.level)}</span>`;
 const badge=priorReportBadge(f);
 const status=`<span class="item-status" data-state="${esc(state)}">${esc(String(state||'Unverified').replaceAll('_',' '))}</span>`;
 return `<div class="report-item" data-group="${esc(kind)}">${riskMarker(kind,f)}<button class="inspect" aria-haspopup="dialog">${tag}<span class="issue-heading"><span class="item-title" data-title="${esc(title)}">${mdTitle(title)}</span>${badge}</span>${status}<span aria-hidden="true">›</span></button><template><div class="reader-meta">${tag}${status}${badge}${esc(meta)}</div>${detail}${reviewHistory(f)}${extra}</template></div>`;
}
function confirmedRelatedCount(review){
 return (review.breachloom_validation?.related_project_findings||[]).filter(item=>item.status==='confirmed').length;
}
function relatedHeading(review){
 return confirmedRelatedCount(review)===review.breachloom_validation?.related_project_findings?.length?
  'Confirmed in other same-host assessments':'Other same-host assessments';
}
function runtimeItems(review,related=false){
 const v=review.breachloom_validation;
 const rank={confirmed:0,proposed:1,duplicate:3,rejected:4};
 const items=numberReportRecords((related?v.related_project_findings:v.findings)||[]);
 return items.sort((a,b)=>(rank[a.status]??2)-(rank[b.status]??2)).map(f=>{
  const manual=!related&&!f._recordNumber&&review.manual_runtime_review?.finding_id===f.id?review.manual_runtime_review:null;
  return reportItem(related?'related':'current',f,f.status||'Unverified',[
   ['Classification',manual?.classification||f.classification],['Observed behavior',f.description],
   ['Verdict basis',f.verdict_reason],['Impact',f.impact],['Recommended fix',f.remediation],
   ['Hosts',f.affected_hosts?.join(', ')],['Source references',[...(f.case_ids||[]),...(f.signal_ids||[])].join(', ')],
   ['Manual source correlation',manual?.source_path],['Exposure limits',manual?.exposure_limit],['Link basis',manual?.link_basis?.replaceAll('_',' ')],
   ['Assessment',[f.audit_id||(!related&&v.audit_id),f.audit_status||(!related&&v.audit_status)].filter(Boolean).join(' · ')],
   ['Evidence',related?'':[(f.proof_present?'Proof text recorded':'No proof in exported detail'),(f.evidence_count||0)+' inline evidence items',(f.retest_count||0)+' retests'].join(' · ')]
  ]);
 }).join('');
}
function unresolvedGroups(review){
 const rows=auditRows(review,'unresolved_hypotheses');
 return {open:rows.filter(row=>row.state!=='duplicate_candidate'),
  duplicates:rows.filter(row=>row.state==='duplicate_candidate')};
}
function dependencyPaths(paths){
 if(!Array.isArray(paths)||!paths.length)return '';
 const first=paths.slice(0,2).map(esc).join(' · ');
 const rest=paths.slice(2);
 return `<small>${first}</small>`+(rest.length?`<details>${disclosure('Additional dependency paths',rest.length,'inventory')}${rest.map(path=>`<small>${esc(path)}</small>`).join('')}</details>`:'');
}
function showSecurityBugs(){
 const review=d.security_review,tm=review.threat_model||{},analysis=tm.agent_analysis||{};
 const ideas=analysis.attack_ideas||[],invariants=analysis.invariants||[],findings=review.findings||[];
 const {open:unresolved,duplicates}=unresolvedGroups(review);
 const sourceFindings=auditRows(review,'source_supported_candidates');
 for(const candidate of findings.filter(f=>f.category==='perplexity_source_audit')){
  if(!sourceFindings.some(f=>f.id===candidate.id))sourceFindings.push({...candidate});
 }
 const rejectedCases=auditRows(review,'rejected_candidates');
 groupReviewHistory([...sourceFindings,...unresolved,...rejectedCases]);
 const scannerFindings=findings.filter(f=>f.category!=='perplexity_source_audit');
 const dismissedScanner=scannerFindings.filter(f=>f.triage?.disposition==='dismissed_after_source_review').length;
 const validated=(review.breachloom_validation?.findings||[]).filter(f=>f.status==='confirmed').length;
 const related=(review.breachloom_validation?.related_project_findings||[]).length;
 const proposed=(review.breachloom_validation?.findings||[]).filter(f=>f.status==='proposed').length;
 const rejected=(review.breachloom_validation?.findings||[]).filter(f=>f.status==='rejected').length;
 const evidence=new Map();
 for(const item of [...(tm.entry_points||[]),...(tm.inputs||[]),...(tm.role_model?.guard_indicators||[]),...(tm.data_assets||[]),...(tm.data_flows||[]),...(tm.query_observations||[]),...(review.api_specs?.operations||[])]){
  if(item.id)evidence.set(item.id,item);
 }
 const source=id=>{
  const item=evidence.get(id);
  if(!item)return esc(id);
  const loc=item.location;
  return esc(id)+' · '+esc(loc?loc.file+':'+loc.line:item.method+' '+item.path);
 };
 const stats=[[validated,'Confirmed'],[related,'Other assessments'],[proposed,'Pending'],[rejected,'Rejected'],
  [sourceFindings.length,'Source leads'],[scannerFindings.length,'Signals'],[unresolved.length,'Unresolved'],[ideas.length,'Hypotheses']];
 const headline=`<div class="finding-stats">${stats.filter(([n,label])=>n||label==='Confirmed').map(([n,label])=>`<div><strong>${fmt(n)}</strong>${label}</div>`).join('')}</div>`;
 $('#content').insertAdjacentHTML('beforeend',headline);
 if(review.breachloom_validation?.findings?.length)
  $('#content').insertAdjacentHTML('beforeend',panel('Runtime findings',runtimeItems(review)));
 if(related)
  $('#content').insertAdjacentHTML('beforeend',panel(relatedHeading(review),runtimeItems(review,true)));
 // Source-supported and unresolved are both static hypotheses that still need external
 // validation; "supported" is a review-confidence tier, not a validation outcome. Show both,
 // tagged by confidence, so no real finding is hidden behind that internal distinction.
 const allLeads=[...sourceFindings.map(f=>({...f,_confidence:'source-supported'})),
  ...unresolved.map(f=>({...f,_confidence:'unresolved lead'}))];
 if(allLeads.length){
  const rank=f=>{const words=(String(f.severity||'').toLowerCase().split('(')[0].match(/critical|high|medium|low|info/g)||[]);return Math.min(...words.map(word=>({critical:0,high:1,medium:2,low:3,info:4})[word]),5);};
  const priorityIds=(review.next_actions||[]).map(action=>/^Validate ([A-Za-z0-9-]+):/.exec(action)?.[1]).filter(Boolean);
  const priority=f=>{const index=priorityIds.indexOf(f.id);return index<0?priorityIds.length:index;};
  const rows=allLeads.sort((a,b)=>priority(a)-priority(b)||rank(a)-rank(b)||String(a.title||'').localeCompare(String(b.title||''))).map(f=>{
   const match=(review.breachloom_validation?.findings||[]).find(row=>[...(row.case_ids||[]),...(row.signal_ids||[])].includes(f.id));
   const ambiguous=f._recordNumber&&match;
   const runtime=ambiguous?null:match;
   const entry=candidateEntryPath(f);
   const probe=f.local_validation,observed=readableProbe(typeof probe==='string'?probe:[probe?.static,probe?.dynamic].filter(Boolean).join(' '));
   const probeDetail=observed?`<details><summary>Local source probe</summary><p>${esc(observed)}</p>${probe?.not_run?`<p><b>Not checked:</b> ${esc(probe.not_run)}</p>`:''}</details>`:'';
   return reportItem('source',f,ambiguous?'Ambiguous ID':runtime?.status||f._confidence||'Source only',[
    ['Runtime association',ambiguous?'Several saved records share this ID. The runtime status cannot be assigned to a specific record.':''],
    ['Source path',entry],['Description',f.description],['Impact',f.impact],
    ['Runtime verdict basis',runtime?.verdict_reason],['Next check',f.validation_step||f.next_test||f.next_validation||'Design a controlled regression test'],
    ['Remediation',f.remediation]],probeDetail);
  });
  $('#content').insertAdjacentHTML('beforeend',panel('Source findings (all, by confidence)','<p class="sub">Every source hypothesis is listed. The status badge is review confidence (source-supported vs unresolved lead), not a validation outcome — none is dynamically confirmed until a runtime check or Breachloom says so.</p>'+rows.join('')));
 }
 const ownerItems=[...sourceFindings,...unresolved];
 const counts=new Map();
 for(const item of ownerItems)counts.set(item.id,(counts.get(item.id)||0)+1);
 const questions=ownerPanel(ownerItems.map((item,index)=>({...item,index,
  _display_id:counts.get(item.id)>1&&item._run_label?`${item.id} (${item._run_label})`:item.id})));
 if(questions){
  $('#content').insertAdjacentHTML('beforeend',questions);
  const section=$('#content').lastElementChild;
  section.onclick=event=>{
   const ref=event.target.closest('.owner-ref');
   if(!ref)return;
   const buttons=$('#content').querySelectorAll('[data-group="source"] .inspect,[data-group="unresolved"] .inspect');
   const target=buttons[Number(ref.dataset.ownerIndex)];
   if(target)openReader(target);
  };
 }
 if(duplicates.length){
  const rows=duplicates.map(item=>reportItem('duplicate',item,'Duplicate',[
   ['Recorded duplicate of',item.duplicate_of||'Original ID unavailable']]));
  $('#content').insertAdjacentHTML('beforeend',`<details class="panel">${disclosure('Duplicates in this review',rows.length,'archive')}${rows.join('')}</details>`);
 }
 const changed=rejectedCases.filter(f=>f.verification?.verdict==='supported'&&f.final_review?.verdict==='rejected');
 if(changed.length){
  const rows=changed.map(f=>reportItem('rejected',f,'Rejected',[]));
  $('#content').insertAdjacentHTML('beforeend',`<details class="panel">${disclosure('Rejected after final review',rows.length,'archive')}${rows.join('')}</details>`);
 }
 if(unresolved.length){
  const rows=unresolved.map(h=>reportItem('unresolved',h,'Unresolved',[
   ['Latest assessment',h.followup?.assessment||h.why_unresolved||h.reason||'Evidence incomplete'],
   ['Next check',h.followup?.next_test||h.next_validation||h.next_check||h.next_test]]));
  $('#content').insertAdjacentHTML('beforeend',panel('Unresolved source hypotheses',rows.join('')));
 }
 const audit=latestSourceAudit(review),c=audit?.coverage||{};
 if(audit){
  const allGaps=[...(audit.uncovered_areas||[]).map(gap=>({area:'Review-wide',gap:typeof gap==='string'?gap:gap.reason||gap.title||JSON.stringify(gap)})),
   ...(audit.areas||[]).flatMap(area=>(area.gaps||[]).map(gap=>({area:area.prefix,gap})))];
  const gaps=[],seenAreas=new Set();
  for(const item of allGaps){if(gaps.length>=6)break;if(!seenAreas.has(item.area)){gaps.push(item);seenAreas.add(item.area)}}
  const rows=gaps.map(item=>[esc(item.area),esc(item.gap)]);
  const touched=c.areas_touched??new Set((audit.areas||[]).map(area=>area.prefix)).size;
  const discovered=knownAreaTotal(c.areas_discovered,touched)??knownAreaTotal(audit.areas_catalog?.length,touched);
  const untouched=c.untouched_areas?.length??(discovered===null?null:Math.max(0,discovered-touched));
  const resolved=(audit.resolved_coverage_gaps||[]).length;
  const others=allGaps.filter(item=>!gaps.includes(item));
  const remainingGaps=others.length?`<details>${disclosure('Additional coverage checks',others.length,'quality')}${table(['Area','Open check'],others.map(item=>[esc(item.area),esc(item.gap)]))}</details>`:'';
  $('#content').insertAdjacentHTML('beforeend',panel('Latest coverage and next work',`<p><strong>${discovered===null?fmt(touched)+' areas sampled; repository-wide count not enumerated':fmt(touched)+'/'+fmt(discovered)+' areas sampled'}</strong> · ${esc(attemptedAreasText(c))} · ${esc(auditPathText(audit))} · ${fmt(allGaps.length)} open coverage gaps${resolved?' · '+fmt(resolved)+' resolved by later evidence':''} · ${untouched===null?'not-sampled area count unknown':fmt(untouched)+' areas not sampled'}.</p><p>Next: validate source candidates, then revisit recorded gaps and areas not sampled. Runtime validation: ${esc(readableState(c.runtime_validation))}.</p>${gaps.length?table(['Area','Open check'],rows):''}${remainingGaps}`));
 }
 for(const extra of [review.perplexity_audit,...(review.audit_addenda||[])].filter(row=>row&&row!==audit)){
  const c=extra.coverage||{},touched=c.areas_touched||0,total=knownAreaTotal(c.areas_discovered,touched),gaps=[...(extra.uncovered_areas||[]).map(gap=>({area:'Review-wide',gap:typeof gap==='string'?gap:gap.reason||gap.title||JSON.stringify(gap)})),...(extra.areas||[]).flatMap(area=>(area.gaps||[]).map(gap=>({area:area.prefix,gap})))];
  $('#content').insertAdjacentHTML('beforeend',panel('Earlier '+auditLabel(extra),`<p>${total===null?fmt(touched)+' areas sampled; repository-wide count not enumerated':fmt(touched)+'/'+fmt(total)+' areas sampled'} · ${esc(auditPathText(extra))} · ${fmt(gaps.length)} open gaps. This run has its own coverage; counts are not added to the latest run.${esc(inventoryContrast(extra,audit))}</p>${gaps.length?table(['Area','Open check'],gaps.slice(0,6).map(item=>[esc(item.area),esc(item.gap)])):''}`));
 }
 if(review.repository_areas?.length){
  const rows=review.repository_areas.map(area=>[esc(area.path),esc(area.purpose),esc(area.live_target_relation)]);
  $('#content').insertAdjacentHTML('beforeend',panel('Repository areas',table(['Path','Purpose','Live target relation'],rows)));
 }
 const assetNames=(analysis.assets||[]).map(x=>x.name),actorNames=(analysis.actors||[]).map(x=>x.name);
 if(actorNames.length||assetNames.length||invariants.length){
  const scope=`<div class="case-grid"><div><h3>Actors</h3><p>${esc(actorNames.join(' · ')||'Not modeled')}</p></div><div><h3>Protected assets</h3><p>${esc(assetNames.join(' · ')||'Not modeled')}</p></div></div>`;
  const rules=invariants.length?`<div class="case-rules"><h3>Security invariants</h3><ol>${invariants.map(x=>`<li>${esc(x.statement)}</li>`).join('')}</ol></div>`:'';
  $('#content').insertAdjacentHTML('beforeend',panel('System model',scope+rules));
 }
 if(ideas.length){
  const cards=ideas.map((x,i)=>{
   const note=(review.hypothesis_triage||[]).find(n=>n.idea_index===i);
   const status=note?.status?.replaceAll('_',' ')||'needs validation';
   const trace=(tm.source_trace?.traces||[]).find(t=>t.idea_index===i);
   const traced=trace?`<details><summary>Agent source trace · ${esc((trace.assessment||'unreviewed').replaceAll('_',' '))} · ${trace.references?.length||0} checked lines</summary><p class="case-note">${esc(trace.assessment_reason||'Static interpretation; runtime behavior requires testing.')}</p>${trace.flow?`<p><b>Flow:</b> ${esc(trace.flow)}</p>`:''}${trace.guard?`<p><b>Guard:</b> ${esc(trace.guard)}</p>`:''}${trace.bypass_condition?`<p><b>Candidate condition:</b> ${esc(trace.bypass_condition)}</p>`:''}${trace.next_check?`<p><b>Next check:</b> ${esc(trace.next_check)}</p>`:''}<ul>${(trace.references||[]).map(ref=>`<li><code>${esc(ref.path+':'+ref.line)}</code> · ${esc(ref.source_line)}</li>`).join('')}</ul></details>`:'';
   return `<article class="case-card"><div class="row"><h3>H${i+1} · ${esc(x.statement)}</h3>${badge(status,true)}</div>${note?.reason?`<p class="case-note">${esc(note.reason)}</p>`:''}<p><b>Check:</b> ${esc(note?.next_check||x.validation_step)}</p>${traced}<details><summary>Source basis (${x.basis_ids?.length||0})</summary><ul>${(x.basis_ids||[]).map(id=>`<li>${source(id)}</li>`).join('')}</ul></details></article>`;
  }).join('');
  $('#content').insertAdjacentHTML('beforeend',panel('Attack hypotheses',`<p class="sub">Generated from repository evidence. A source basis identifies where to inspect; it does not establish an exploit.</p>${cards}`));
 }
 if(review.analog_hypotheses?.length){
  const cards=review.analog_hypotheses.map(x=>{
   const source=typeof x.source_url==='string'&&/^https:\/\//.test(x.source_url)?`<a href="${esc(x.source_url)}" target="_blank" rel="noreferrer noopener">${esc(x.source_product+' '+x.source_id)} ↗</a>`:esc(x.source_product+' '+x.source_id);
   const question=x.question||Object.entries(x).find(([key])=>key.endsWith('_question'))?.[1]||'Review this analogous issue';
   return `<article class="case-card"><div class="row"><h3>${esc(x.id)} · ${esc(question)}</h3>${badge((x.state||'unverified').replaceAll('_',' '),true)}</div><p>${esc(x.source_review)}</p><p><b>Next check:</b> ${esc(x.next_check)}</p><details><summary>Research and code basis</summary><ul><li>${source}</li>${(x.source_paths||[]).map(path=>`<li>${esc(path)}</li>`).join('')}</ul></details></article>`;
  }).join('');
  $('#content').insertAdjacentHTML('beforeend',panel('Comparable-product leads',`<p class="sub">These public issues suggest tests. They are not findings in this project.</p>${cards}`));
 }
 if(review.source_guard_checks?.length){
  const rows=review.source_guard_checks.map(x=>[esc(x.title)+'<small>'+esc(x.code_refs.join(' · '))+'</small>',esc(x.guard),esc(x.expected_runtime_result)+'<small>'+esc(x.state.replaceAll('_',' '))+'</small>']);
  $('#content').insertAdjacentHTML('beforeend',panel('Additional guard checks',`<p class="sub">The source contains these controls; runtime behavior has not been verified.</p>${table(['Boundary','Observed guard','Expected test result'],rows)}`));
 }
 const sca=scannerFindings.filter(f=>f.category==='sca');
 if(sca.length){
  const order={critical:0,high:1,medium:2,low:3,info:4};
  sca.sort((a,b)=>(order[a.reported_severity]??5)-(order[b.reported_severity]??5)||a.title.localeCompare(b.title));
  const rows=sca.map(f=>{
   const dep=f.evidence?.find(e=>e.dependency)?.dependency||{};
   const versions=(dep.installed_versions||[]).join(', ');
   const affected=dep.affected_versions||'unspecified',patched=dep.patched_versions;
   const fix=dep.fix_available;
   const patchText=patched?`${patched} patched`
    :fix&&typeof fix==='object'&&fix.version?`Suggested fix ${fix.version}`
    :fix===true?'Fix available; version not supplied'
    :fix===false?'No automatic fix reported':'Patch version not supplied';
   const url=dep.advisory_url;
   const title=typeof url==='string'&&/^https:\/\//.test(url)?`<a href="${esc(url)}" target="_blank" rel="noreferrer noopener">${esc(f.title)} ↗</a>`:esc(f.title);
   const paths=dependencyPaths(dep.paths);
   return [esc(dep.package||f.location?.package||'unknown package')+'<small>'+esc(versions?versions+' installed':'Installed version not in audit output; check lockfile')+' · '+esc(affected)+' affected · '+esc(patchText)+'</small>'+ paths,title,badge(f.reported_severity,true)+'<small>'+esc(f.status)+' · '+esc((f.reachability||'unknown').replaceAll('_',' '))+(dep.dev_only?' · dev dependency':'')+'</small>'];
  });
  const preview=rows.slice(0,5),remaining=rows.length>preview.length?`<details>${disclosure('Additional dependency advisories',rows.length-preview.length,'inventory')}${table(['Package and version','Advisory','State'],rows.slice(preview.length))}</details>`:'';
  $('#content').insertAdjacentHTML('beforeend',panel('Dependency advisories',`<p class="sub">${sca.length} imported advisory signals. Installed versions need reachability and impact review; these are not confirmed exploitable paths.</p>${table(['Package and version','Advisory','State'],preview)}${remaining}`));
 }
 const other=scannerFindings.filter(f=>f.category!=='sca');
 if(other.length){
  const dismissed=other.filter(f=>f.triage?.disposition==='dismissed_after_source_review');
  const pending=other.filter(f=>f.triage?.disposition!=='dismissed_after_source_review');
  const groups=new Map();
  for(const f of other){const key=f.tool||f.scanner||f.evidence?.[0]?.tool||'Scanner';groups.set(key,(groups.get(key)||0)+1)}
  const summary=[...groups].map(([tool,count])=>`${count} ${tool}`).join(' · ');
  const rowFor=f=>{
   const message=String(f.title||'Scanner message unavailable').replace(/\[([^\]]+)\]\([^)]+\)/g,'$1');
   const short=message.length>150?message.slice(0,147).trimEnd()+'…':message;
   const rule=f.evidence?.[0]?.rule;
   const detail=(message.length>150?`<details><summary>Full scanner message</summary><p>${esc(message)}</p></details>`:'')+(f.triage?.reason?`<details><summary>Source triage</summary><p>${esc(f.triage.reason)}</p></details>`:'');
   const dismissed=f.triage?.disposition==='dismissed_after_source_review';
   return [esc(f.location?.file||'unknown location')+(f.location?.line?':'+f.location.line:''),
    `<b>${esc(f.id||'signal')}</b><small>${esc(f.evidence?.[0]?.tool||f.tool||'Scanner')}${rule?' · '+esc(rule):''}</small><span>${esc(short)}</span>${detail}`,
    badge(dismissed?'Source dismissed':f.status,!dismissed)+'<small>'+esc(f.reported_severity||f.severity||'unknown')+' reported · '+(dismissed?'reviewed source, raw signal retained':'unverified')+'</small>'];
  };
  const rows=pending.map(rowFor);
  const preview=rows.slice(0,5),remaining=rows.length>preview.length?`<details>${disclosure('Additional scanner signals',rows.length-preview.length,'signal')}${table(['Location','Signal','State'],rows.slice(preview.length))}</details>`:'';
  $('#content').insertAdjacentHTML('beforeend',panel('Other scanner signals',`<p class="sub">Non-dependency scanners: ${esc(summary)} raw signals · ${dismissed.length} source-dismissed · ${pending.length} not dismissed. The overall total also includes dependency advisories. Source reachability and runtime impact require evidence.</p>${pending.length?table(['Location','Signal','State'],preview)+remaining:blank('No pending scanner signals in this group.')}`));
  if(dismissed.length)$('#content').insertAdjacentHTML('beforeend',panel('Source-dismissed scanner signals',`<p class="sub">Raw scanner results retained for review. These were dismissed using source evidence at the pinned commit.</p>${table(['Location','Signal','State'],dismissed.map(rowFor))}`));
 }
 const unknowns=analysis.unknowns||[];
 const gaps=[...unknowns,...(tm.limitations||[])].filter(Boolean);
 if(gaps.length)$('#content').insertAdjacentHTML('beforeend',panel('What still needs checking',`<ul>${gaps.map(x=>`<li>${esc(x)}</li>`).join('')}</ul><p><a href="#security">Inspect routes, contracts and query evidence →</a></p>`));
}

function showBugs(step){
 if(hasSecurityReview)return showSecurityBugs();
 const catalog=d.mitigations||{};
 const all=d.matches.map((m,index)=>({index,file:m.file,line:m.line,rule:m.rule,title:catalog[m.rule]?.title||m.rule}));
 const items=all.filter(m=>!d.matches[m.index].triage);
 const fixes=d.reviewed_changes||[];
 const example=d.matches.findIndex(m=>m.suggestion);
 let visible=items,current=-1;
 const start=step===undefined?(example>=0?example:0):Number(step);
 if(all.length>items.length){
   $('#content').insertAdjacentHTML('beforeend',panel('Filtered test matches',blank('Decisions marked these as likely false positives for production code. They remain in the local verdict.')+table(['File','Line','Rule'],all.filter(m=>d.matches[m.index].triage).map(m=>[esc(m.file),m.line,esc(m.rule)]))));
 }
 const header=`<div class="fixStats"><div><strong>${fmt(items.length)}</strong> active matches</div><div><strong>${fmt(new Set(items.map(m=>m.file)).size)}</strong> files with matches</div><div><strong>${fixes.length}</strong> verified dashboard fixes</div></div>`;
 $('#content').insertAdjacentHTML('beforeend',header+blank('Matches need human review. The scan does not establish that any of them are vulnerabilities.'));
 function card(entry,location,status,language,review){
  const code=(title,content,kind)=>`<div class="sample ${kind}"><div class="row"><b>${esc(title)}</b>${kind==='after'?'<button id="copyFix">Copy code</button>':''}</div><pre><code>${esc(content)}</code></pre></div>`;
  return `<div class="row"><h2>${esc(entry.title)}</h2>${badge(status,review)}</div><p class="sub">${esc(location)}</p><p class="description">${esc(entry.detail)}</p>
    <div class="codepair">${code('Before · '+language,entry.before,'before')}${code('Suggested change · '+language,entry.after,'after')}</div>
    <div class="verify"><b>Verification</b><p>${esc(entry.verify)}</p></div>`;
 }
 function enableCopy(entry){
   const button=$('#copyFix');
   button.onclick=async()=>{
    try{await navigator.clipboard.writeText(entry.after);button.textContent='Copied'}
    catch{const range=document.createRange();range.selectNodeContents($('.after code'));const sel=window.getSelection();sel.removeAllRanges();sel.addRange(range);button.textContent='Selected · copy manually'}
   };
 }
 if(!items.length&&!fixes.length){
   $('#content').insertAdjacentHTML('beforeend',panel('No active matches',blank('Check Evidence for raw policy matches, test status and incomplete source analyses.')));
 }
 if(fixes.length){
   const f=fixes[0];
   $('#content').insertAdjacentHTML('beforeend',`<section class="panel fix">${card(f,f.file,'Fixed and verified','JavaScript',false)}</section>`);
   enableCopy(f);
 }
 if(!items.length)return;
 $('#content').insertAdjacentHTML('beforeend','<section class="panel fix" id="fix"></section>');
 function select(idx){
   current=idx; const position=visible.findIndex(row=>row.index===idx);
   const m=d.matches[idx], targeted=m.suggestion;
   const e=targeted||catalog[m.rule];
   if(!e){$('#fix').innerHTML=blank('No mitigation is available for this check.');return}
   const where=m.file+' · line '+m.line+' · '+m.rule;
   $('#fix').innerHTML=card(e,where,targeted?.status||'Illustrative Rust example','Rust',true)+
    `<div class="row fixNav"><button id="prevFix" ${position<=0?'disabled':''}>← Previous</button><a href="#evidence">Evidence</a><button id="nextFix" ${position<0||position===visible.length-1?'disabled':''}>Next →</button></div>`;
   $('#nextFix').onclick=()=>choose(visible[position+1].index);
   $('#prevFix').onclick=()=>choose(visible[position-1].index);
   enableCopy(e);
 }
 function choose(idx){
   if(!items.some(m=>m.index===idx))return;
   history.replaceState(null,'','#bugs/'+idx);
   select(idx);$('#fix').scrollIntoView({block:'start'});
 }
 select(items.some(m=>m.index===start)?start:items[0].index);
 list('Policy matches',items,o=>o.rule,rows=>table(['File and line','Rule','Review'],rows.map(o=>[esc(o.file)+'<small>Line '+o.line+'</small>',esc(o.title),`<button class="openFix" data-issue="${o.index}">View fix →</button>`])),rows=>{visible=rows; if(!rows.length){$("#fix").hidden=true;return} $("#fix").hidden=false;select(rows.some(o=>o.index===current)?current:rows[0].index)});
 $('#list').onclick=e=>{const b=e.target.closest('button[data-issue]');if(b)choose(Number(b.dataset.issue))};
}
