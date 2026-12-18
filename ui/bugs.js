function riskMarker(kind,item){
 return item.id?`<span class="risk-anchor" data-risk-kind="${esc(kind)}" data-risk-id="${esc(item.id)}"></span>`:'';
}
function focusRiskFinding(kind,encodedId){
 if(!['current','related','source'].includes(kind)||!encodedId)return;
 let id;
 try{id=decodeURIComponent(encodedId)}catch{return}
 const marker=[...document.querySelectorAll('.risk-anchor')].find(node=>node.dataset.riskKind===kind&&node.dataset.riskId===id);
 if(!marker)return;
 const row=marker.closest('tr');
 row?.classList.add('risk-target');
 row?.scrollIntoView({block:'center'});
}


function showSecurityBugs(){
 const review=d.security_review,tm=review.threat_model||{},analysis=tm.agent_analysis||{};
 const ideas=analysis.attack_ideas||[],invariants=analysis.invariants||[],findings=review.findings||[];
 const unresolved=auditRows(review,'unresolved_hypotheses');
 const sourceFindings=auditRows(review,'source_supported_candidates');
 for(const candidate of findings.filter(f=>f.category==='perplexity_source_audit')){
  if(!sourceFindings.some(f=>f.id===candidate.id))sourceFindings.push(candidate);
 }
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
 const headline=`<div class="fixStats"><div><strong>${fmt(validated)}</strong> this triage confirmed</div><div><strong>${fmt(related)}</strong> other assessments confirmed</div><div><strong>${fmt(rejected)}</strong> rejected on deployment</div><div><strong>${fmt(proposed)}</strong> awaiting validation</div><div><strong>${fmt(sourceFindings.length)}</strong> source candidates</div><div><strong>${fmt(scannerFindings.length)}</strong> scanner signals</div>${unresolved.length?`<div><strong>${fmt(unresolved.length)}</strong> unresolved source hypotheses</div>`:''}${ideas.length?`<div><strong>${fmt(ideas.length)}</strong> attack hypotheses</div>`:''}</div>`;
 const intro=review.breachloom_validation?`Breachloom reported ${validated} confirmed, ${rejected} rejected on the tested deployment, and ${proposed} awaiting validation in this ${review.breachloom_validation.audit_status} triage. ${related} confirmed findings belong to other same-host project assessments. Source code candidates and scanner signals remain separate from live proof.`:(review.executive_summary||analysis.summary||'');
 $('#content').insertAdjacentHTML('beforeend',headline+`<p class="note">${esc(intro)}</p>`);
 if(review.breachloom_validation?.findings?.length){
  const rows=review.breachloom_validation.findings.map(f=>{
   const classification=(review.manual_runtime_review?.finding_id===f.id&&review.manual_runtime_review.classification)||f.classification;
   const correlation=review.manual_runtime_review?.finding_id===f.id?`<details><summary>Manual source correlation</summary><p>${esc(review.manual_runtime_review.source_path)}</p><p>${esc(review.manual_runtime_review.exposure_limit)}</p><small>${esc((review.manual_runtime_review.link_basis||'').replaceAll('_',' '))}</small></details>`:'';
   const fix=f.remediation?`<details><summary>Recommended fix</summary><p>${esc(f.remediation)}</p></details>`:'';
   return [riskMarker('current',f)+(classification?`<strong>${esc(classification)}</strong><br>`:'')+esc(f.title)+(f.verdict_reason?'<small><b>Validation:</b> '+esc(f.verdict_reason)+'</small>':'<small>'+esc(f.description||'No observation summary supplied')+'</small>')+correlation+fix,badge(f.status,true)+'<small>'+esc(f.severity||'unknown')+'</small>',esc(f.impact||'Impact not supplied')];
  });
  $('#content').insertAdjacentHTML('beforeend',panel('Runtime findings',`<p class="sub">Breachloom reported these states during its ${esc(review.breachloom_validation.audit_status)} audit. Open Security review for source IDs and evidence counts.</p>${table(['Observation','Reported state','Impact'],rows)}`));
 }
 if(related){
  const rows=review.breachloom_validation.related_project_findings.map(f=>[riskMarker('related',f)+esc(f.title)+'<small>Assessment '+esc(f.audit_id)+' · '+esc(f.audit_status||'unknown')+'</small>',badge(f.severity||'unknown',true),esc(f.description||'Observation not supplied')+'<details><summary>Impact and remediation</summary><p>'+esc(f.impact||'Impact not supplied')+'</p><p>'+esc(f.remediation||'Remediation not supplied')+'</p></details>']);
  $('#content').insertAdjacentHTML('beforeend',panel('Confirmed in other same-host assessments',`<p class="sub">These findings were reported in separate Breachloom assessments. Check each assessment outcome and evidence before remediation.</p>${table(['Finding','Severity','Observed behavior'],rows)}`));
 }
 if(sourceFindings.length){
  const rank=f=>{const words=(String(f.severity||'').toLowerCase().split('(')[0].match(/critical|high|medium|low|info/g)||[]);return Math.min(...words.map(word=>({critical:0,high:1,medium:2,low:3,info:4})[word]),5);};
  const priorityIds=(review.next_actions||[]).map(action=>/^Validate ([A-Za-z0-9-]+):/.exec(action)?.[1]).filter(Boolean);
  const priority=f=>{const index=priorityIds.indexOf(f.id);return index<0?priorityIds.length:index;};
  const rows=sourceFindings.sort((a,b)=>priority(a)-priority(b)||rank(a)-rank(b)||String(a.title||'').localeCompare(String(b.title||''))).map(f=>{
   const runtime=(review.breachloom_validation?.findings||[]).find(row=>[...(row.case_ids||[]),...(row.signal_ids||[])].includes(f.id));
   const entry=candidateEntryPath(f);
   const probe=f.local_validation,observed=readableProbe(typeof probe==='string'?probe:[probe?.static,probe?.dynamic].filter(Boolean).join(' '));
   const probeDetail=observed?`<details><summary>Local source probe</summary><p>${esc(observed)}</p>${probe?.not_run?`<p><b>Not checked:</b> ${esc(probe.not_run)}</p>`:''}</details>`:'';
   const severity=riskSeverityParts(f.severity);
   return [riskMarker('source',f)+'<strong>'+esc(f._display_id||f.id||'Unnumbered')+'</strong> · '+esc(f.title)+(severity.note?'<small>'+esc(severity.note)+'</small>':'')+'<small>'+esc(entry)+'</small>'+probeDetail+(runtime?.verdict_reason?'<small><b>Runtime verdict basis:</b> '+esc(runtime.verdict_reason)+'</small>':''),badge(runtime?runtime.status:'Source only',true)+'<small>'+esc(severity.level)+' source rating</small>',esc(f.validation_step||f.next_test||f.next_validation||'Design a controlled regression test').replaceAll('/','/<wbr>')];
  });
  $('#content').insertAdjacentHTML('beforeend',panel('Source leads and runtime outcome',`<p class="sub">Source conditions are separate from deployed impact. Rejected means Breachloom did not validate impact on the approved deployment.</p>${table(['Candidate','Reported state','Next check'],rows)}`));
 }
 if(unresolved.length){
  const rows=unresolved.map(h=>[esc((h._display_id||h.id||'')+' · '+(h.title||h.statement||'')),esc(h.followup?.assessment||h.why_unresolved||h.reason||'Evidence incomplete'),esc(h.followup?.next_test||h.next_validation||h.next_check||h.next_test||'Trace and validate the source path')]);
  $('#content').insertAdjacentHTML('beforeend',panel('Unresolved source hypotheses',`<p class="sub">These are open questions from source review, not confirmed findings.</p>${table(['Hypothesis','Latest assessment','Next check'],rows)}`));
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
  const remainingGaps=others.length?`<details><summary>Show ${fmt(others.length)} more coverage checks</summary>${table(['Area','Open check'],others.map(item=>[esc(item.area),esc(item.gap)]))}</details>`:'';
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
   const paths=(dep.paths||[]).slice(0,2).join(' · ');
   return [esc(dep.package||f.location?.package||'unknown package')+'<small>'+esc(versions?versions+' installed':'Installed version not in audit output; check lockfile')+' · '+esc(affected)+' affected · '+esc(patchText)+'</small>'+ (paths?'<small>'+esc(paths)+'</small>':''),title,badge(f.reported_severity,true)+'<small>'+esc(f.status)+' · '+esc((f.reachability||'unknown').replaceAll('_',' '))+(dep.dev_only?' · dev dependency':'')+'</small>'];
  });
  const preview=rows.slice(0,5),remaining=rows.length>preview.length?`<details><summary>Show ${fmt(rows.length-preview.length)} more dependency advisories</summary>${table(['Package and version','Advisory','State'],rows.slice(preview.length))}</details>`:'';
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
  const preview=rows.slice(0,5),remaining=rows.length>preview.length?`<details><summary><span class="whenClosed">Show ${fmt(rows.length-preview.length)} more scanner signals</span><span class="whenOpen">Hide additional scanner signals</span></summary>${table(['Location','Signal','State'],rows.slice(preview.length))}</details>`:'';
  $('#content').insertAdjacentHTML('beforeend',panel('Other scanner signals',`<p class="sub">Non-dependency scanners: ${esc(summary)} raw signals · ${dismissed.length} source-dismissed · ${pending.length} pending triage. The overall total also includes dependency advisories. Source reachability and runtime impact require evidence.</p>${pending.length?table(['Location','Signal','State'],preview)+remaining:blank('No pending scanner signals in this group.')}`));
  if(dismissed.length)$('#content').insertAdjacentHTML('beforeend',panel('Source-dismissed scanner signals',`<p class="sub">Raw scanner results retained for review. These were dismissed using source evidence at the pinned commit.</p>${table(['Location','Signal','State'],dismissed.map(rowFor))}`));
 }
 const unknowns=analysis.unknowns||[];
 const gaps=[...unknowns,...(tm.limitations||[])].filter(Boolean);
 if(gaps.length)$('#content').insertAdjacentHTML('beforeend',panel('What still needs checking',`<ul>${gaps.map(x=>`<li>${esc(x)}</li>`).join('')}</ul><p><a href="#security">Inspect routes, contracts and query evidence →</a></p>`));
}

function showBugs(step){
 if(d.security_review&&(d.security_review.threat_model||d.security_review.findings?.length||d.security_review.perplexity_audit))return showSecurityBugs();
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
