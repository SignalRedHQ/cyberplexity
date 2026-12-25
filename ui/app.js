'use strict';
// Install the renderer in the shared asset. A running viewer can serve new
// assets with an older Python wrapper that executes this file immediately.
window.renderCyberplexityReport=function(){
const $=s=>document.querySelector(s);
// Keep large numeric IDs exact in the UI and in JSON exports. Use the native
// fast path for ordinary reports. A reviver visits every field, even strings.
let exactNumbers;
function parseReportText(text){
 if(typeof JSON.rawJSON!=='function'||!/(?:\[|[:,])\s*-?\d{16}/.test(text))return JSON.parse(text);
 return JSON.parse(text,function(key,value,context){
  if(typeof value!=='number'||Number.isSafeInteger(value)||!context?.source||
     !/^-?\d+$/.test(context.source))return value;
  // Show the digits as text. Remember the owning field so a quoted ID
  // with the same digits is still a string on export.
  exactNumbers??=new WeakMap();
  if(!exactNumbers.has(this))exactNumbers.set(this,new Map());
  exactNumbers.get(this).set(key,context.source);
  return context.source;
 });
}
function reportJson(value,indent){
 if(!exactNumbers)return JSON.stringify(value,null,indent);
 return JSON.stringify(value,function(key,current){
  const saved=exactNumbers.get(this)?.get(key);
  return saved!==undefined&&saved===current?JSON.rawJSON(saved):current;
 },indent);
}
const d=parseReportText($('#data').textContent);
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
/*MARKDOWN*/
// Report text can contain arbitrary repository content. Keep HTML inert and
// never fetch images or resolve relative links against the local viewer.
const md=window.markdownit({html:false,breaks:true}).disable(['image','code']);
md.validateLink=url=>/^https?:\/\//i.test(url);
md.renderer.rules.link_open=(tokens,index,options,env,self)=>{
 tokens[index].attrSet('target','_blank');
 tokens[index].attrSet('rel','noopener noreferrer');
 return self.renderToken(tokens,index,options);
};
const inlineMd=window.markdownit({html:false}).disable(['image','link','autolink']);
const mdTitle=value=>inlineMd.renderInline(String(value??''));
function markdown(value){
 const text=String(value??'');
 // A short code sample may have both fences on the same line.
 const sample=/^\x60{3}([^\n\x60]+)\x60{3}$/.exec(text.trim());
 return '<div class="report-md">'+(sample?'<pre><code>'+esc(sample[1])+'</code></pre>':md.render(text))+'</div>';
}
function formatReportText(container){
 // Only format prose nodes. Leave existing links, controls and source code intact.
 const nodes=container.querySelectorAll('.prose, .case-card p, .case-card h3, .case-rules li, .reader-field div, .reader-body p, .cell-value, .cell-value small, .cell-value p');
 for(const el of nodes){
  if(el.closest('.report-md, code, pre, a, .md-inline'))continue;
  for(const node of [...el.childNodes]){
   if(node.nodeType!==Node.TEXT_NODE||!/[\x60*_[~]|^\s*(?:#|>|-|\d+\.)\s/m.test(node.data))continue;
   const block=el.childNodes.length===1&&el.matches('.prose,.reader-field>div,.cell-value');
   const fragment=document.createElement('template');
   fragment.innerHTML=block?markdown(node.data):'<span class="md-inline">'+mdTitle(node.data)+'</span>';
   node.replaceWith(fragment.content);
  }
 }
}
const plainScannerMessage=v=>String(v??'').replace(/\[([^\]]+)\]\([^)]+\)/g,'$1');
const symbols={
archive:'M3 4h18v4H3z M5 8v12h14V8 M9 12h6',
signal:'M2 12h5l3-8 4 16 3-8h5',
history:'M3 11a9 9 0 1 1 2 7 M3 5v6h6 M12 7v5l3 2',
quality:'M3 6l2 2 3-4 M11 6h10 M3 13l2 2 3-4 M11 13h10 M3 20l2 2 3-4 M11 20h10',
bugs:'M12 3 2 21h20L12 3z M12 9v5 M12 17v1',
run:"M3 3h18v14H9l-6 4z M7 8h10 M7 12h7",cost:"M3 3v18h18 M8 17v-4 M13 17V6 M18 17v-7",
overview:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
evidence:'M12 3 4 6v6q0 6 8 10 8-4 8-10V6z M8 12l3 3 5-6',
inventory:'M3 7 12 2 21 7v10l-9 5-9-5z M3 7l9 5 9-5 M12 12v10',
sources:'M12 2a10 10 0 1 0 .01 0 M2 12h20 M12 2q-9 10 0 20 9-10 0-20',
plan:'M6 5H4v16h16V5h-2 M9 3h6v4H9z M8 12h8 M8 16h6',
save:'M12 2v13m-5-5 5 5 5-5 M4 16v5h16v-5',
moon:'M20 15A9 9 0 0 1 9 3a9.5 9.5 0 1 0 11 12Z',
sun:'M12 7a5 5 0 1 1-.01 0 M12 1v2m0 18v2M1 12h2m18 0h2M4 4l2 2m12 12 2 2M4 20l2-2M18 6l2-2',
file:'M5 2h9l5 5v15H5z M14 2v6h5 M9 13h6M9 17h4',
flag:'M5 22V4q4-3 8 0t7 0v10q-4 3-8 0t-7 0'
};
const icon=k=>`<svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"><path d="${symbols[k]}"/></svg>`;
function disclosure(label,count,symbol){
 return `<summary class="disclosure"><span class="disclosure-icon">${icon(symbol)}</span><span class="disclosure-title">${esc(label)}</span><span class="disclosure-count">${fmt(count)}</span></summary>`;
}
const isAws=Boolean(d.report_kind==='aws'&&d.aws_audit);
const hasSecurityReview=Boolean(d.security_review?.breachloom_validation?.findings?.length||
 d.security_review?.breachloom_validation?.related_project_findings?.length||d.security_review?.audit_addenda?.length||d.security_review?.threat_model||d.security_review?.findings?.length||d.security_review?.perplexity_audit);
const hasWorkflow=Boolean(isAws||d.security_review?.audit_addenda?.some(a=>a.api_events?.length)||d.trace?.length||d.security_review?.perplexity_audit?.api_events?.length);
const nav=isAws?{overview:'Overview',workflow:'Tool workflow',security:'Security review',bugs:'Findings & hypotheses',evidence:'Evidence'}:{overview:'Overview',...(hasWorkflow?{workflow:'Tool workflow'}:{}),...(d.quality?{quality:'Quality & licenses'}:{}),...(hasSecurityReview||d.security_review?.scanner_execution_addenda?.length||d.security_scanners?.reports?.length||d.security_review?.api_specs||d.security_review?.breachloom_validation||d.security_review?.perplexity_audit?{security:'Security review'}:{}),...(hasSecurityReview?{bugs:'Findings & hypotheses'}:d.inventory.rust_files||d.matches.length?{bugs:'Bugs & fixes'}:{}),evidence:'Evidence',inventory:'Inventory',sources:'Sources',plan:'Review plan'};
symbols.security=symbols.evidence;
symbols.workflow='M3 12h4l3-5 4 10 3-5h4 M17 3h4v4 M17 17h4v4';
if(d.game_economy){nav.economy='Game economics (legacy)';symbols.economy=symbols.cost}
for(const section of d.special_sections||[]){
 if(/^[a-z][a-z0-9-]*$/.test(section.id)){
  const key='section:'+section.id;nav[key]=section.title||section.id;symbols[key]=symbols.evidence;
 }
}
if(d.trace?.length)nav.run="Harness chat";
const s=d.summary,t=s.tests,r=d.research,refs=r.references||[],batches=r.batches||[],tests=d.imported_results;
const components=d.inventory.manifests.flatMap(m=>m.components.map(c=>({...c,manifest:m.manifest})));
const advice=reviewAdvice(r,components);
const mode={offline:'Offline',decider:'Decisions',online:'Search',agent:'Agent',full:'Full'}[d.mode];
const audit=d.security_review?.perplexity_audit;
const auditRows=(review,key)=>{
 const runs=savedCampaigns(review);
 const rows=[];
 const outcome={source_supported_candidates:'Source supported',rejected_candidates:'Rejected',unresolved_hypotheses:'Unresolved'}[key];
 let number=0;
 for(const run of runs){
  number++;
  const commit=run.source_commit||run.commit;
  const revision=commit||run.source_digest;
  const label=revision?(commit?'commit ':'snapshot ')+String(revision).slice(0,12):'';
  for(const row of run[key]||[]){
   rows.push({...row,_run_label:`run ${number}`,_revision:label,_outcome:outcome});
  }
 }
 return numberReportRecords(rows).map(row=>({...row,_display_id:row._recordNumber?`${row.id} (${row._run_label})`:row.id}));
};
const verdict=d.security_review&&auditRows(d.security_review,'source_supported_candidates').length?'Review required':audit?.state?.startsWith('paused')?'Audit paused':audit?'Audit wave recorded':{review_required:'Review required',incomplete:'Incomplete',no_flags_in_checked_evidence:d.security_review?'Static checks only':d.inventory.rust_files?'No policy flags':'Review complete'}[d.decision];
const reportState=$('#monitor')?.dataset.status;
const displayVerdict=verdict==='Review complete'&&reportState&&reportState!=='output ready'?
 (reportState==='stopped'?'Partial report':reportState==='running'?'Intermediate report':'Saved snapshot'):verdict;
const date=new Date(d.generated_at).toLocaleString('en-US',{dateStyle:'medium',timeStyle:'short'});
const badge=(text,warn=false)=>`<span class="badge ${warn?'warn':''}">${esc(text)}</span>`;
const neutralBadge=text=>`<span class="badge neutral">${esc(text)}</span>`;
const severityOrder={critical:0,high:1,error:1,medium:2,moderate:2,warning:2,low:3,info:4,note:4,unknown:5};
const auditPathText=a=>{
 const c=a?.coverage||{},area=c.source_paths_mentioned_in_sandbox??c.source_paths_read;
 const repository=c.repository_paths_mentioned_in_sandbox;
 const inventory=c.source_files_in_scope??a?.source_files;
 const areaText=area==null?'unknown':fmt(area);
 const observed=repository!=null&&repository!==area?`${areaText} area ${area===1?'path':'paths'}; ${fmt(repository)} repository ${repository===1?'path':'paths'}`:`${areaText} source ${area===1?'path':'paths'}`;
 return `${observed} observed in source commands${inventory==null?'':`; inventory: ${fmt(inventory)} source files`}`;
};
const inventoryContrast=(earlier,latest)=>{
 const old=earlier?.coverage?.source_files_in_scope??earlier?.source_files;
 const current=latest?.coverage?.source_files_in_scope??latest?.source_files;
 return old!=null&&current!=null&&old!==current?` Separate file inventories: ${fmt(old)} here, ${fmt(current)} in the latest run.`:'';
};
const knownAreaTotal=(value,touched=0)=>Number.isInteger(value)&&value>=Math.max(touched,1)?value:null;
const attemptedAreasText=coverage=>Number.isInteger(coverage?.areas_attempted)
 ?`${fmt(coverage.areas_attempted)} attempted; ${fmt(Math.max(0,coverage.areas_attempted-(coverage.areas_touched||0)))} without observed source reads`
 :'attempted area count not recorded';
const readableState=value=>{
 const text=String(value||'not performed').replaceAll('_',' ');
 if(text==='not run')return 'not performed';
 if(text==='wave complete continue available')return 'wave complete; continuation available';
 return text;
};
const readableProbe=value=>String(value||'').replaceAll("''",'empty string');
const scannerReason=value=>({max_codeql_languages:'Language budget reached',
 max_codeql_scopes_per_language:'Scope budget reached',codeql_scope_offset:'Earlier scanner wave',
 max_lockfiles_per_manager:'Lockfile budget reached'}[value]||
 (String(value||'').includes(' ')?String(value):readableState(value)));
const scannerScope=value=>value==='unassigned_sources'?'Sources outside selected scopes':value;
const scannerScopeLabel=scope=>scope.state==='nonzero_exit'&&scope.json_valid===true
 ?`Audit JSON received (exit ${scope.exit_code??'nonzero'})`
 :scope.state==='execution_unknown'?'Run status not recorded':readableState(scope.state||'unknown');
const scannerScopeDetail=scope=>scope.results_count!=null?`${fmt(scope.results_count)} raw ${scope.results_count===1?'result':'results'}`
 :scope.reported_entries_count!=null?`${fmt(scope.reported_entries_count)} ${scope.reported_entries_kind||'report entries'} reported`
 :scope.vulnerabilities_reported!=null?`${fmt(scope.vulnerabilities_reported)} vulnerabilities reported`
 :scope.state==='nonzero_exit'&&scope.json_valid===true?'Advisory count not recorded in this receipt'
 :scope.reason?scannerReason(scope.reason):scope.analyze_state||scope.create_state||'Result count not recorded';
const auditLabel=audit=>audit?.execution_environment==='perplexity_computer_sandbox'?'Computer source review':audit?.execution_environment==='perplexity_agent_sandbox'?'Agent source review':'Source review';
const latestSourceAudit=review=>{
 const addenda=review.audit_addenda||[];
 return [...addenda].reverse().find(item=>knownAreaTotal(item.coverage?.areas_discovered,item.coverage?.areas_touched||0)!==null)
  ||review.perplexity_audit||addenda.at(-1)||null;
};
const blank=text=>`<p class="empty">${esc(text)}</p>`;
const panel=(name,body,key='')=>`<section class="panel"><div class="row"><h2>${esc(name)}</h2>${key?`<a class="more" href="#${key}">View all →</a>`:''}</div>${body}</section>`;
const candidateEntryPath=f=>{
 const location=f.location||f.references?.[0]?.location||f.references?.[0]||f.source_refs?.[0]||{};
 if(location.file||location.path)return `${location.file||location.path}${location.line?':'+location.line:''}`;
 for(const value of [f.entry_to_effect,f.source_audit?.entry_to_effect,f.trace]){
  const path=Array.isArray(value)?value[0]:value;
  if(typeof path==='string'&&path.trim())return path;
 }
 return 'Entry path not recorded';
};
function confirmedFindingCard(review){
 const finding=(review.breachloom_validation?.findings||[]).find(f=>f.status==='confirmed')||(review.breachloom_validation?.related_project_findings||[]).find(f=>f.status==='confirmed'&&f.severity==='high')||(review.breachloom_validation?.related_project_findings||[]).find(f=>f.status==='confirmed');
 if(!finding)return '';
 const location=finding.locations?.[0];
 const classification=(review.manual_runtime_review?.finding_id===finding.id&&review.manual_runtime_review.classification)||finding.classification;
 return `<section class="panel confirmed-finding"><div class="row"><div><p class="finding-label">Confirmed vulnerability · ${esc(finding.severity||'severity unknown')} · Breachloom</p><h2>${classification?esc(classification)+' · ':''}${esc(finding.title)}</h2></div>${badge('confirmed',true)}</div>${location?`<p><b>Affected endpoint:</b> ${esc(location)}</p>`:''}${finding.description?`<p><b>Observed:</b> ${esc(finding.description)}</p>`:''}${finding.impact?`<p><b>Impact:</b> ${esc(finding.impact)}</p>`:''}<p class="sub">Runtime status is reported by Breachloom${finding.audit_id?' in another project assessment ('+esc(finding.audit_status||'status unknown')+')':''}. Inspect the assessment evidence before remediation.</p><a class="more" href="#bugs">Open finding details →</a></section>`;
}
function sourceFindingCard(review){
 const rank=f=>{const words=(String(f.severity||'').toLowerCase().split('(')[0].match(/critical|high|medium|low|info/g)||[]);return Math.min(...words.map(word=>({critical:0,high:1,medium:2,low:3,info:4})[word]),5);};
 const candidates=auditRows(review,'source_supported_candidates');
 const rejectedIds=new Set((review.breachloom_validation?.findings||[]).filter(f=>f.status==='rejected').flatMap(f=>[...(f.case_ids||[]),...(f.signal_ids||[])]));
 const candidatePool=[...candidates,...(review.findings||[]).filter(f=>f.category==='perplexity_source_audit'&&!candidates.some(c=>c.id===f.id))].filter(f=>f._recordNumber||!rejectedIds.has(f.id));
 const finding=[...candidatePool].sort((a,b)=>rank(a)-rank(b))[0];
 if(!finding)return '';
 const trace=candidateEntryPath(finding);
 const probe=finding.local_validation;
 const probeText=readableProbe(typeof probe==='string'?probe:probe?.static||probe?.dynamic);
 return `<section class="panel confirmed-finding"><div class="row"><div><p class="finding-label">Top of ${fmt(candidatePool.length)} source candidates · ${esc(finding.severity||'severity unknown')} · ${esc(finding._display_id||finding.id||'unidentified')}</p><h2>${esc(finding.title)}</h2></div>${badge('Runtime unverified',true)}</div>${trace!=='Entry path not recorded'?`<p><b>Entry path:</b> ${esc(trace)}</p>`:''}${probeText?`<p><b>Local source probe:</b> ${esc(probeText)}</p>`:''}<p><b>Next check:</b> ${esc(finding.next_validation||finding.validation_step||finding.source_audit?.next_check||'Verify the observed path in a controlled runtime test.')}</p><p class="sub">Deployment and exploitability remain unverified.</p><a class="more" href="#bugs">Open evidence and next test →</a></section>`;
}
function campaignStatusCard(){
 const selected=latestSourceAudit(d.security_review||{});
 if(!selected)return '';
 const c=selected.coverage||{},touched=c.areas_touched||0,total=knownAreaTotal(c.areas_discovered,touched);
 const gaps=(selected.uncovered_areas||[]).length+(selected.areas||[]).reduce((n,area)=>n+(area.gaps||[]).length,0),remaining=total===null?null:Math.max(0,total-touched);
 const resolved=(selected.resolved_coverage_gaps||[]).length;
 const diagnostics=d.api_errors?.length?`<p class="sub">${fmt(d.api_errors.length)} auxiliary stage issues · <a href="#evidence">review diagnostics</a></p>`:'';
 const state=selected.state||selected.status;
 const validation=d.security_review?.breachloom_validation;
 const stage=`<p class="sub">Source campaign: ${esc(readableState(state||'unknown'))}. ${validation?'Breachloom results attached: '+esc(readableState(validation.audit_status||'unknown'))+'.':'No Breachloom results are attached to this report.'}</p>`;
 return panel('Source audit coverage',`<p><strong>${total===null?fmt(touched)+' areas sampled; repository-wide count not enumerated':fmt(touched)+' of '+fmt(total)+' areas sampled'}</strong> · ${esc(attemptedAreasText(c))} · ${esc(auditPathText(selected))}.</p><p>${fmt(gaps)} open coverage gap records${resolved?'; '+fmt(resolved)+' resolved by later evidence':''}; ${remaining===null?'not-sampled area count unknown':fmt(remaining)+' areas were not sampled'}. Runtime validation: ${esc(readableState(c.runtime_validation||d.security_review?.coverage?.runtime?.state))}.</p>${stage}<p class="sub">Observed paths do not establish complete file or line reads, or that other paths are safe.</p>${diagnostics}`,'security');
}
function securityPriorities(review){
 const tm=review.threat_model||{},audit=latestSourceAudit(review),c=audit?.coverage||{};
 const errors=tm.engine?.error_count||0,unreadable=review.scope?.unreadable_files||0;
 const actions=[];
 if((review.breachloom_validation?.findings||[]).some(f=>f.status==='confirmed')||confirmedRelatedCount(review))
  actions.push(['Address runtime findings','Open the confirmed observations, preserve the proof, and verify each fix.','bugs']);
 const rejectedIds=new Set((review.breachloom_validation?.findings||[]).filter(f=>f.status==='rejected').flatMap(f=>[...(f.case_ids||[]),...(f.signal_ids||[])]));
 const candidates=auditRows(review,'source_supported_candidates').filter(f=>f._recordNumber||!rejectedIds.has(f.id));
 if(candidates.length){
  const rank=f=>Math.min(...(String(f.severity||'').toLowerCase().split('(')[0].match(/critical|high|medium|low|info/g)||[]).map(word=>({critical:0,high:1,medium:2,low:3,info:4})[word]),5);
  const lead=[...candidates].sort((a,b)=>rank(a)-rank(b))[0];
  const check=lead.next_validation||lead.next_test||lead.validation_step||'Review the recorded source evidence and design a controlled check.';
  actions.push([`Start with ${lead._display_id||lead.id}`,check,'bugs']);
 }
 if(!audit&&tm.state)
  actions.push(['Start source audit waves','Trace selected routes through inputs, guards, state changes and sinks; record the files and spans read.','security']);
 if(audit){
  const open=(audit.uncovered_areas||[]).length+(audit.areas||[]).reduce((n,area)=>n+(area.gaps||[]).length,0);
  if(open)actions.push(['Close source gaps',`${fmt(open)} open coverage checks remain; inspect the ledger and revisit affected paths and opposing guards.`,'security']);
  const total=knownAreaTotal(c.areas_discovered,c.areas_touched||0);
  const untouched=c.untouched_areas?.length??(total===null?null:Math.max(0,total-(c.areas_touched||0)));
  if(untouched===null)actions.push(['Enumerate audit scope','The repository-wide area total is unknown; map remaining routes and trust boundaries before calling the review complete.','security']);
  else if(untouched)actions.push(['Expand coverage',`${fmt(untouched)} discovered areas have not been sampled.`,'security']);
 }
 if(errors)actions.push(['Repair static query coverage',`Inspect ${fmt(errors)} analyzer errors and rerun the affected queries.`,'security']);
 if(unreadable)actions.push(['Inspect incomplete source analysis',`${fmt(unreadable)} inventoried files could not be fully analyzed; inspect the recorded reasons and parser support.`,'evidence']);
 if(!actions.length)actions.push(['Plan the next validation',review.next_actions?.[0]||'Inspect the report evidence and choose a focused source or runtime check.','security']);
 return panel('Do next',`<ol>${actions.slice(0,5).map(([title,detail,key])=>`<li><a href="#${key}"><b>${esc(title)}</b></a> · ${esc(detail)}</li>`).join('')}</ol>`);
}
function securitySummaryText(review){
 const tm=review.threat_model||{};
 const confirmed=(review.breachloom_validation?.findings||[]).filter(f=>f.status==='confirmed').length;
 const related=confirmedRelatedCount(review);
 const proposed=(review.breachloom_validation?.findings||[]).filter(f=>f.status==='proposed').length;
 const rejected=(review.breachloom_validation?.findings||[]).filter(f=>f.status==='rejected').length;
 const candidates=auditRows(review,'source_supported_candidates').length;
 const signals=(review.findings||[]).filter(f=>f.category!=='perplexity_source_audit').length;
 const dismissed=(review.findings||[]).filter(f=>f.category!=='perplexity_source_audit'&&f.triage?.disposition==='dismissed_after_source_review').length;
 if(review.breachloom_validation?.findings?.length)
  return `${confirmed} confirmed in this triage, ${related} confirmed in other same-host assessments, ${rejected} rejected on the tested deployment, and ${proposed} awaiting validation. ${candidates} source candidates; ${signals} raw scanner signals (${dismissed} source-dismissed, ${signals-dismissed} not dismissed).`;
 if(!review.perplexity_audit&&tm.state)
  return `Static baseline mapped ${fmt(tm.entry_points?.length||0)} entry indicators and ${fmt(tm.sinks?.length||0)} sink indicators. Iterative source paths and runtime behavior have not been audited.`;
 return review.executive_summary||tm.agent_analysis?.summary||'The review has no summary yet.';
}
function securityGraphs(review,selectedAudit){
 const c=selectedAudit?.coverage||{},touched=c.areas_touched||0,total=knownAreaTotal(c.areas_discovered,touched);
 const share=total?Math.max(0,Math.min(100,100*touched/total)):0;
 const gaps=(selectedAudit?.uncovered_areas||[]).length+(selectedAudit?.areas||[]).reduce((n,area)=>n+(area.gaps||[]).length,0);
 const areaChart=total===null?blank('A repository-wide area count was not recorded. See the source audit ledger for observed paths.'):
  `<div class="chart"><div class="ring" role="img" aria-label="${touched} of ${total} discovered areas sampled" style="background:conic-gradient(var(--accent) 0 ${share}%,var(--line) ${share}% 100%)"><div>${touched}/${total}<small>sampled</small></div></div><div class="legend"><span><i style="background:var(--accent)"></i>Sampled<b>${touched}</b></span><span><i style="background:var(--line)"></i>Not sampled<b>${Math.max(0,total-touched)}</b></span></div></div><p class="sub">${fmt(gaps)} open gap records. Sampling does not mean every path or invariant was reviewed.</p>`;
 const verdicts=review.breachloom_validation?.findings||[];
 const counts=new Map();for(const finding of verdicts){const status=String(finding.status||'unknown');counts.set(status,(counts.get(status)||0)+1)}
 const order=['confirmed','proposed','rejected','unknown'];
 const entries=[...counts].sort((a,b)=>order.indexOf(a[0])-order.indexOf(b[0]));
 const max=Math.max(1,...entries.map(([,n])=>n));
 const verdictChart=entries.length?`<div class="bars">${entries.map(([status,n])=>`<div class="bar"><span>${esc(status.replaceAll('_',' '))}</span><div><i style="width:${100*n/max}%"></i></div><b>${n}</b></div>`).join('')}</div><p class="sub">Current Breachloom assessment only. ${fmt(confirmedRelatedCount(review))} confirmed observations from other same-host assessments are shown separately.</p>`:
  blank('No runtime verdicts are attached to this review. Source candidates remain unverified.');
 return `<div class="grid security-charts">${panel('Source area sampling',areaChart,'security')}${panel('Runtime verdicts',verdictChart,'bugs')}</div>`;
}
function scannerCoverageText(review,raw,dismissed){
 const scoring=review.coverage?.scanner_findings;
 const label=Number.isInteger(scoring?.triaged)&&Number.isInteger(scoring?.total)
  ?`${fmt(scoring.triaged)}/${fmt(scoring.total)} scored by Decider`:`${fmt(raw-dismissed)} pending triage`;
 return `${label} · ${fmt(dismissed)} source-dismissed`;
}
function supplyChainOverview(review){
 const dep=review.coverage?.dependency_review,history=review.coverage?.historical_fix_review;
 const comparisons=review.coverage?.cross_project_equivalence;
 if(!dep&&!history&&!comparisons)return '';
 let dependency='';
 if(dep){
  const versions=dep.exact_versions>0&&dep.checked_versions!=null
   ?`<strong>${fmt(dep.checked_versions)}/${fmt(dep.exact_versions)}</strong> exact versions checked`
   :'No version total recorded';
  const lines=dep.use_site_read_basis==='recorded_line_spans'
   ?` · ${fmt(dep.advisory_leads_with_all_recorded_use_sites_read||0)} with all recorded import lines in read ranges`:'';
  const gaps=[[dep.unresolved_count,'unresolved declarations'],[dep.unparsed_lockfiles,'unparsed lockfiles'],
   [dep.advisory_details_omitted,'advisory details omitted'],[dep.advisory_details_failed,'detail requests failed']]
   .filter(([n])=>n>0).map(([n,label])=>fmt(n)+' '+label);
  dependency=panel('Dependency paths',`<p>${versions} · ${esc(readableState(dep.state||'unknown'))}</p>
   <p>${fmt(dep.advisory_matched_versions||0)} versions matched advisories · ${fmt(dep.advisory_leads_with_source_check||0)} with a source check · ${fmt(dep.advisory_leads_without_source_check||0)} unchecked${lines}</p>
   ${gaps.length?'<p class="sub">'+gaps.join(' · ')+'</p>':''}<p class="sub">Source checks alone cannot establish reachability.</p>`,'security');
 }
 const recorded=n=>Number.isInteger(n)?fmt(n):'—';
 const checks=Number.isInteger(history?.fixes_both_checks_complete)
  ?`Patched path ${recorded(history.fixes_bypass_checked)} · Similar paths ${recorded(history.fixes_similar_paths_checked)} · Both ${recorded(history.fixes_both_checks_complete)}`
  :'Separate check counts were not recorded.';
 const fixes=history?panel('Earlier security fixes',`<p><strong>${fmt(history.fixes_in_current_source||0)}</strong> relevant diffs · ${fmt(history.fixes_source_reviewed||0)} with a source check</p>
  <p>History collection · ${esc(readableState(history.state||'unknown'))}${history.truncated?' · commit list truncated':''}</p>
  <p class="sub">${checks}</p>`,'security'):'';
 const cross=comparisons?panel('Cross-project comparisons',`<p><strong>${recorded(comparisons.assessments)}</strong> assessments · ${recorded(comparisons.areas_with_assessment)} distinct areas</p>
  <p class="sub">${recorded(comparisons.equivalent_found)} reported matches · ${recorded(comparisons.not_applicable)} not applicable · ${recorded(comparisons.unknown)} unknown</p>`,'security'):'';
 return `<div class="grid security-charts">${dependency}${fixes}${cross}</div>`;
}
function diagnosticsPanel(){
 const errors=d.api_errors||[];
 if(!errors.length)return '';
 const stage=message=>{
  if(message.startsWith('Context returned'))return ['Documentation passages','No approved external passage entered the review.'];
  if(message.startsWith('Agent repository investigation'))return ['Preliminary repository summary','This stage did not return structured output; inspect the source campaign for its independent file reads.'];
  if(message.startsWith('Agent source trace'))return ['Preliminary source trace','That attempted trace was not usable as evidence.'];
  if(message.startsWith('v1/agent:'))return ['Perplexity Agent transport','The request failed; its result was excluded.'];
  return ['Pipeline stage','Inspect the technical message below.'];
 };
 const rows=errors.map(message=>{const [name,effect]=stage(message);return [esc(name),esc(effect),`<details><summary>Technical message</summary><code>${esc(message)}</code></details>`]});
 return panel('Automation diagnostics',`<p>${fmt(errors.length)} auxiliary stage issues were recorded. Completed source evidence and coverage are shown separately.</p>${table(['Stage','Effect on this report','Detail'],rows)}`);
}
const tableColumnRole=heading=>{
 if(/^(idea|status|reported state|reported severity|severity|type|format|version|batch|results|retained|operations|open gaps|source reads|extraction|review state|method|execution)$/i.test(heading))return 'compact';
 if(/^(finding|hypothesis|observation|candidate|reference|component|contract file|area|targeted query|search query|project)$/i.test(heading))return 'title';
 return 'detail';
};
const table=(heads,rows,className='')=>{
 if(!rows.length)return blank('No entries to display.');
 const roles=heads.map(tableColumnRole);
 const inspect=rows.some(row=>row.some(c=>String(c).length>95))&&!rows.some(row=>row.some(c=>String(c).includes('<button')));
 const cell=(c,i)=>`<td class="col-${roles[i]||'detail'}" data-label="${esc(heads[i]||'Detail')}"><div class="cell-value">${c??'—'}</div></td>`;
 return `<div class="table-scroll${inspect?' inspectable':''}"><table${className?` class="${esc(className)}"`:''}><thead><tr>${heads.map((h,i)=>`<th class="col-${roles[i]}">${esc(h)}</th>`).join('')}${inspect?'<th aria-label="Details"></th>':''}</tr></thead><tbody>${rows.map(row=>`<tr>${row.map(cell).join('')}${inspect?'<td class="inspect-action"><button class="inspect" aria-label="View row details">›</button></td>':''}</tr>`).join('')}</tbody></table></div>`;
};
const reader=document.createElement('dialog');
reader.className='report-reader';
reader.setAttribute('aria-labelledby','reader-title');
function openReader(button){
 const row=button.closest('tr, .report-item');
 const section=row.closest('.panel')?.querySelector('h2,.disclosure-title')?.textContent||'Report details';
 const template=row.querySelector('template');
 let body,title;
 if(template){
  title=row.querySelector('.item-title').dataset.title;
  body=template.innerHTML;
 }else{
  const cells=[...row.querySelectorAll('td[data-label]')];
  const first=cells[0].querySelector('.cell-value').cloneNode(true);
  first.querySelectorAll('small,details').forEach(node=>node.remove());
  title=first.textContent.trim();
  const useTitle=title.length>0&&title.length<150&&!first.querySelector('a,.report-md,.md-inline')&&!cells[0].querySelector('small,details');
  if(!useTitle)title=section;
  body=cells.slice(useTitle?1:0).map(cell=>readerField(cell.dataset.label,cell.firstElementChild.innerHTML)).join('');
 }
 reader.innerHTML=`<header><span class="caps">${esc(title===section?'Report details':section)}</span><button autofocus aria-label="Close details">×</button></header><div class="reader-body"><h2 id="reader-title">${mdTitle(title)}</h2>${body}</div>`;
 formatReportText(reader);
 reader.querySelectorAll('details').forEach(el=>el.open=true);
 reader.querySelector('button').onclick=()=>reader.close();
 if(!reader.open)reader.showModal();
 reader.scrollTop=0;
}
function readerField(label,html){
 return html?`<section class="reader-field"><h3>${esc(label)}</h3><div>${html}</div></section>`:'';
}
reader.onclick=e=>{
 if(e.target!==reader)return;
 const r=reader.getBoundingClientRect();
 if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)reader.close();
};
$('#content').onclick=event=>{
 const row=event.target.closest('.inspectable>table>tbody>tr,.report-item');
 if(!row||event.target.closest('a,summary,input,select,button:not(.inspect)'))return;
 if(!event.target.closest('.inspect')&&window.getSelection()?.toString())return;
 const button=row.querySelector('.inspect');
 if(button){button.focus({preventScroll:true});openReader(button)}
};
function wave(){
 let paths='';
 for(let i=0;i<35;i++){
  let p='';
  for(let x=0;x<=500;x+=4){
   const y=75+Math.sin(x/62+i*.049)*32+Math.sin(x/36-.7)*13+(i-17)*2.45*(1+.43*Math.cos(x/51));
   p+=(x?'L':'M')+x+' '+y.toFixed(1);
  }
  paths+=`<path d="${p}"/>`;
 }
 return `<svg class="wave" viewBox="0 0 500 160" preserveAspectRatio="none" aria-hidden="true" fill="none" stroke="currentColor" stroke-width=".8" opacity=".62">${paths}</svg>`;
}
const checkName=key=>({
 syntax:'Syntax',long_line:'Lines over 120 characters',long_function:'Functions over 100 lines',
 trailing_whitespace:'Trailing whitespace',ignored_test:'Ignored tests',empty_test:'Empty tests',
 unsafe_block:'Unsafe blocks',dbg_macro:'Debug macros',unwrap_or_expect_method:'Unwrap or expect'
}[key]||key.replaceAll('_',' '));
function languageCoverage(detail=false){
 const entries=Object.entries(s.languages||{}).sort((a,b)=>b[1].files-a[1].files);
 if(!entries.length)return '';
 const rows=entries.map(([lang,item])=>{
  const count=Object.values(item.observations).reduce((a,b)=>a+b,0);
  const engine=item.engine==='text'?'Text only':'Syntax · '+item.engine;
  const checked=item.checked+' / '+item.files;
  const extra=detail&&item.checked?'<small>'+item.checks.map(c=>esc(checkName(c))).join(' · ')+'</small>':'';
  const windows=r.index?'<small>'+fmt(r.index.languages?.[lang])+' indexed windows</small>':'';
  return [esc(lang)+'<small>'+esc(engine)+'</small>'+extra,
   (item.checked===item.files?checked:badge(checked,true))+windows,
   fmt(count)+' advisory'+(item.policy_matches?'<small>'+fmt(item.policy_matches)+' policy matches</small>':'')];
 });
 return panel('Language coverage',table(['Language','Checked','Observations'],rows)+
  blank(fmt(s.files_parsed)+' parsed · '+fmt(s.text_only_files)+' text only · '+fmt(s.unreadable)+' incomplete'),detail?'':'evidence');
}
function securityOverview(){
 const review=d.security_review,tm=review.threat_model||{},analysis=tm.agent_analysis||{};
 const selectedAudit=latestSourceAudit(review);
 const ideas=analysis.attack_ideas||[],triage=review.hypothesis_triage||[];
 const {open:unresolved}=unresolvedGroups(review);
 const sourceCandidates=auditRows(review,'source_supported_candidates').length;
 const areaInvariants=new Set((selectedAudit?.areas||[]).flatMap(area=>(area.invariants||[]).map(invariant=>area.prefix+'\0'+invariant))).size;
 const scannerSignals=(review.findings||[]).filter(f=>f.category!=='perplexity_source_audit').length;
 const dismissedSignals=(review.findings||[]).filter(f=>f.category!=='perplexity_source_audit'&&f.triage?.disposition==='dismissed_after_source_review').length;
 const confirmed=(review.breachloom_validation?.findings||[]).filter(f=>f.status==='confirmed').length+confirmedRelatedCount(review);
 const proposed=(review.breachloom_validation?.findings||[]).filter(f=>f.status==='proposed').length;
 const metrics=[
  ['evidence','Confirmed vulnerabilities',confirmed,review.breachloom_validation?'Reported by Breachloom across same-host assessments':'No runtime validation recorded','bugs'],
  ['flag','Source candidates',sourceCandidates,'Independently challenged source paths; runtime pending','bugs'],
  ['flag','Scanner signals',scannerSignals,scannerCoverageText(review,scannerSignals,dismissedSignals),'bugs'],
  unresolved.length?['evidence','Unresolved source hypotheses',unresolved.length,'Recorded during the source campaign; validation pending','bugs']:['evidence','Global hypothesis shortlist',ideas.length,'One bounded synthesis; see area checks below','bugs'],
  ['evidence','Area invariants',areaInvariants,'Source area checks, not vulnerability findings','security'],
  ['inventory','Observed routes',tm.entry_points?.length||0,'Static route indicators; deployed routing unverified','security']
 ];
 const cards=`<div class="metrics">${metrics.map(([i,label,value,note,key])=>`<a href="#${key}"><span>${icon(i)}${esc(label)}</span><strong>${fmt(value)}</strong><small>${esc(note)}</small></a>`).join('')}</div>`;
 const severityOrder={critical:0,high:1,medium:2,low:3,info:4,unknown:5};
 const severities=Object.entries(review.risk_summary?.unverified_by_reported_severity||{}).sort((a,b)=>(severityOrder[a[0]]??6)-(severityOrder[b[0]]??6)).map(([name,count])=>neutralBadge(name+' '+count)).join(' ');
 const summaryText=securitySummaryText(review);
 const summary=panel('Security review',`<p>${esc(summaryText)}</p><p class="sub">Scanner-reported severity (raw signals): ${severities}</p><p class="sub">Static hypotheses remain unverified until tested against the authorized target.</p>`,'bugs');
 const ideaRows=ideas.map((idea,index)=>{
  const note=triage.find(row=>row.idea_index===index);
  return [esc('H'+(index+1))+'<small>'+esc((note?.status||'needs_validation').replaceAll('_',' '))+'</small>',esc(idea.statement),esc(note?.next_check||idea.validation_step)];
 });
 const hypotheses=ideas.length?panel('Global hypothesis shortlist',`<p class="sub">These ${fmt(ideas.length)} ideas came from one bounded synthesis. The source campaign recorded ${fmt(areaInvariants)} separate area invariants; inspect them under Security review.</p>`+table(['Idea','Boundary','Validation'],ideaRows,'hypothesis-table')+(review.analog_hypotheses?.length?`<p class="sub overview-foot">${review.analog_hypotheses.length} comparable-product leads are in Findings & hypotheses.</p>`:''),'bugs'):'';
 const unresolvedPanel=unresolved.length?panel('Unresolved source hypotheses',table(['Hypothesis','Latest assessment','Next check'],unresolved.map(h=>[esc((h._display_id||h.id||'')+' · '+(h.title||h.statement||'')),esc(h.followup?.assessment||h.why_unresolved||h.reason||'Evidence incomplete'),esc(h.followup?.next_test||h.next_validation||h.next_check||h.next_test||'Trace and validate the source path')])),'bugs'):'';
 const campaign=selectedAudit?.coverage;
 const knownTotal=knownAreaTotal(campaign?.areas_discovered,campaign?.areas_touched||0);
 const areaLabel=knownTotal!==null?`${fmt(campaign.areas_touched)}/${fmt(knownTotal)} areas sampled`:`${fmt(campaign?.areas_touched)} areas sampled; repository-wide count not enumerated`;
 const campaignGapCount=(selectedAudit?.uncovered_areas||[]).length+(selectedAudit?.areas||[]).reduce((n,area)=>n+(area.gaps||[]).length,0);
 const campaignLine=campaign?`<p>Latest ${auditLabel(selectedAudit)}: ${esc(auditPathText(selectedAudit))}; ${areaLabel}; ${esc(attemptedAreasText(campaign))}; ${fmt(campaignGapCount)} open coverage gaps. Wave ${fmt(selectedAudit.wave)}: ${esc(readableState(selectedAudit.state||selectedAudit.status))}.</p>`:'';
 const earlierAudits=[review.perplexity_audit,...(review.audit_addenda||[])].filter(extra=>extra&&extra!==selectedAudit);
 const addendaLine=earlierAudits.map(extra=>{const c=extra.coverage||{};const touched=c.areas_touched||0,total=knownAreaTotal(c.areas_discovered,touched);const gaps=(extra.uncovered_areas||[]).length+(extra.areas||[]).reduce((n,area)=>n+(area.gaps||[]).length,0);return `<p>Earlier ${auditLabel(extra)}: ${total===null?fmt(touched)+' areas sampled; repository-wide count not enumerated':fmt(touched)+'/'+fmt(total)+' areas sampled'}; ${esc(auditPathText(extra))}; ${fmt(gaps)} open gaps. Coverage is separate.${esc(inventoryContrast(extra,selectedAudit))}</p>`}).join('');
 const scannerPaths=(d.security_scanners?.findings||[]).filter(f=>f.flow_steps?.length).length;
 const checked=review.scope?.source_files_checked;
 const threatCounts=review.threat_model?`${fmt(tm.entry_points?.length||0)} route indicators · ${fmt(tm.inputs?.length||0)} input indicators · ${fmt(tm.sinks?.length||0)} sink indicators · ${fmt(tm.data_flows?.length||0)} bundled threat-query paths`:'Threat mapping not run';
 const scopeText=checked==null?'Source coverage was not recorded.':`${fmt(checked)} source ${checked===1?'file':'files'} checked · ${fmt(review.scope.files_parsed)} parsed · ${fmt(review.scope.unreadable_files)} incomplete analyses.`;
 const coverage=panel('Evidence and limits',`<p>${scopeText}</p>${campaignLine}${addendaLine}<p>${threatCounts} · ${fmt(scannerPaths)} imported scanner paths.</p><p class="sub">Scanner paths are unverified leads. ${fmt(tm.engine?.error_count||0)} Semgrep parse errors. Runtime validation: ${esc(review.coverage?.runtime?.state?.replaceAll('_',' ')||'pending')}.</p>`,'security');
 const warning=selectionWarning(d.section_selection);
 const notice=warning?`<p class="note warn">${esc(warning)} <a href="#evidence">View specialist coverage</a></p>`:'';
 return perplexityOverview()+riskOverview(review)+notice+cards+securityPriorities(review)+securityGraphs(review,selectedAudit)+supplyChainOverview(review)+campaignStatusCard()+summary+unresolvedPanel+hypotheses+coverage;
}
function specialistSection(id){
 const section=(d.special_sections||[]).find(item=>item.id===id);
 if(!section)return '';
 const evidence=section.evidence||[],checks=section.checks||[],gaps=section.gaps||[];
 return panel(section.title||id,`<p>${esc(section.summary||'')} ${badge((section.state||'unknown').replaceAll('_',' '),true)}</p>`+
  table(['Source signal','Location','Observed term'],evidence.map(row=>[esc(row.id||''),esc(row.path||'')+':'+esc(row.line||''),esc(row.matched_term||'')]))+
  `<h3>Review checks</h3>`+table(['Question','Basis','Validation'],checks.map(row=>[esc(row.question),esc((row.evidence_ids||[]).join(', ')),esc(row.validation_step)]))+
  (gaps.length?`<h3>Open gaps</h3>${gaps.map(gap=>`<p class="note">${esc(gap)}</p>`).join('')}`:''));
}
function selectionWarning(selection){
 if(selection?.warning)return selection.warning;
 if(selection?.state==='agent_unavailable'&&selection.sections?.some(row=>row.activation==='not_selected'))
  return 'Automatic specialist selection was unavailable. Some sections have no decision.';
 return '';
}
function sectionSelectionPanel(){
 const selection=d.section_selection;
 if(!selection?.sections?.length)return '';
 const warning=selectionWarning(selection);
 const intro=warning?`<p class="note warn">${esc(warning)}</p>`:selection.state==='explicit_only'?
  '<p>Automatic selection was off.</p>':'';
 const rows=selection.sections.map(row=>{
  const status=selection.state==='agent_unavailable'&&row.activation==='not_selected'?'decision_unavailable':row.activation||'unknown';
  const count=selection.signals_collected===false?'—':Number.isInteger(row.signal_count)?fmt(row.signal_count):
   Array.isArray(selection.signals)?fmt(selection.signals.filter(signal=>signal.section===row.id).length):'—';
  const sample=row.sample_limit_reached?count+' '+badge('limit reached',true):count;
  return [esc(row.title||row.id),badge(status.replaceAll('_',' '),['decision_unavailable','unsupported_decision'].includes(status)),sample,esc(row.reason||'')];
 });
 return panel('Specialist section selection',intro+table(['Section','Activation','Signals','Reason'],rows));
}
function savedCount(value){
 if(typeof value==='string'&&/^\d+$/.test(value))return value;
 return Number.isSafeInteger(value)&&value>=0?fmt(value):'—';
}
function overview(){
 if(hasSecurityReview)return securityOverview();
 const metrics=[
 ['file','Source files',s.source_files_checked??s.rust_files_checked,Object.keys(s.languages||{}).length+' languages · '+d.unreadable.length+' incomplete','evidence'],
 ['evidence','Tests passed',tests.length?t.passed:"—",!tests.length?"No data imported":t.failed+' failed · '+t.skipped+' skipped','evidence'],
 hasSecurityReview?['flag','Findings to validate',d.security_review.findings.length,(d.security_review.threat_model?.agent_analysis?.attack_ideas?.length||0)+' attack hypotheses','bugs']:d.inventory.rust_files?['flag','Policy matches',s.policy_matches,r.triage? r.triage.active+' active · '+r.triage.suppressed+' filtered':'Rust policy','bugs']:['flag','Observations',s.observations||0,'Advisory checks','evidence'],
 ['sources','Unique sources',refs.length,batches.length+' search batches','sources']
 ];
 const cards=`<div class="metrics">${metrics.map(([i,label,v,desc,k])=>`<a href="#${k}"><span>${icon(i)}${label}</span><strong>${v}</strong><small>${desc}</small></a>`).join('')}</div>`;
 const series=[['Passed',t.passed,'var(--accent)'],['Failed',t.failed,'#da7953'],['Skipped',t.skipped,'#a8bbb9']];
 let at=0;
 const arc=series.map(([,v,color])=>{const start=at;at+=v*100/(tests.length||1);return color+' '+start+'% '+at+'%'}).join(',');
 const donut=`<div class="chart"><div class="ring" style="background:conic-gradient(${tests.length?arc:'var(--line) 0% 100%'})"><div>${tests.length?Math.round(100*t.passed/tests.length)+'%':'—'}<small>Pass rate</small></div></div><div class="legend">${series.map(([l,v,c])=>`<span><i style="background:${c}"></i>${l}<b>${v}</b></span>`).join('')}</div></div>`;
 const counts=new Map();
 for(const item of refs){const host=(referenceURL(item.url)?.hostname||'Unavailable');counts.set(host,(counts.get(host)||0)+1)}
 const domains=[...counts].sort((a,b)=>b[1]-a[1]).slice(0,5);
 const bars=domains.length?`<div class="bars">${domains.map(([domain,n])=>`<div class="bar"><span title="${esc(domain)}">${esc(domain)}</span><div><i style="width:${100*n/domains[0][1]}%"></i></div><b>${n}</b></div>`).join('')}</div>`:blank('No sources retrieved. Use an online mode to include research.');
 const batchTable=table(['Search query','Received','New sources'],batches.map(b=>[esc(b.query),b.failed?'Failed':b.received,b.added]));
 const stack=table(['Manifest','Entries','Locked'],d.inventory.manifests.map(m=>[esc(m.manifest),m.components.length,m.components.filter(c=>c.kind==='locked').length]));
 const issues=events.filter(e=>!['passed','filtered'].includes(e.status));
 return perplexityOverview()+cards+languageCoverage()+(r.context?panel('Documentation evidence',`<p>${savedCount(r.context.accepted)} passages supplied to Agent · ${savedCount(r.context.cache_hits)} reused locally</p><small>${advice.checks.length} suggested checks in Review plan</small>`,'plan'):'')+qualitySummary()+runSummary()+(issues.length?panel('Needs attention',eventTable(issues.slice(0,5)),'evidence'):'')+`<div class="grid">${panel('Test results',tests.length?donut:blank("No test evidence supplied for this run."),'evidence')}${panel('Top source domains',bars,'sources')}</div>`+
 (batches.length?panel('Search activity',batchTable,'sources'):'')+panel('Project inventory',stack,'inventory');
}
const events=[...d.matches.map((m,index)=>({index,name:m.file+' · line '+m.line,kind:m.rule,status:m.triage?'filtered':'matched'})),
 ...(d.observations||[]).map(m=>({name:m.file+' · line '+m.line+(m.end_line?'–'+m.end_line:''),kind:checkName(m.rule),status:'advisory',language:m.language})),
 ...d.unreadable.map(m=>({name:m.file,kind:m.reason,status:'incomplete'})),
 ...tests.map(m=>({name:m.name,kind:'Test',status:m.status}))];
const eventTable=rows=>table(['Item','Check','Status'],rows.map(o=>[o.index==null||o.status==='filtered'?esc(o.name):'<a href="#bugs/'+o.index+'">'+esc(o.name)+'</a>',esc(o.kind),badge(o.status,!['passed','filtered'].includes(o.status))]));
function list(title,rows,category,draw,onFilter,include=()=>true){
 const values=[...new Set(rows.map(category))].sort();
 $('#content').insertAdjacentHTML('beforeend',panel(title,`<div class="filters"><input type="search" placeholder="Filter ${title.toLowerCase()}…" aria-label="Search entries"><select aria-label="Filter category"><option value="">All categories</option>${values.map(x=>`<option>${esc(x)}</option>`).join('')}</select></div><div class="sub" id="counter" aria-live="polite"></div><br><div id="list"></div><button id="more">Load more ↓</button>`));
 const filters=$('#content').lastElementChild.querySelector('.filters');
 const input=filters.querySelector('input'),select=filters.querySelector('select');
 const pageSize=50;
 let limit=pageSize;
 function update(){
  const q=input.value.toLowerCase(),v=select.value;
  const results=rows.filter(o=>include(o)&&(!v||category(o)===v)&&Object.values(o).join(' ').toLowerCase().includes(q));
  if(onFilter)onFilter(results);
  $('#list').innerHTML=draw(results.slice(0,limit));
  formatReportText($('#list'));
  const shown=Math.min(limit,results.length),remaining=results.length-shown;
  const total=results.length===rows.length?'':` · ${fmt(rows.length)} total`;
  $('#counter').textContent=`Showing ${fmt(shown)} of ${fmt(results.length)} ${results.length===1?'entry':'entries'}${total}`;
  $('#more').style.display=remaining?'inline-flex':'none';
  $('#more').textContent=`Show ${Math.min(remaining,pageSize)} more ↓`;
 }
 input.oninput=select.onchange=()=>{limit=pageSize;update()};
 $('#more').onclick=()=>{limit+=pageSize;update()};
 rememberTable(title,filters,()=>limit,n=>{limit=n;update()});
 update();
 return update;
}
function areaHistory(rows){
 const visits=new Map();
 for(const row of [...rows].reverse()){
  const key=row.prefix??row;
  if(!visits.has(key))visits.set(key,[]);
  visits.get(key).push(row);
 }
 return [...visits.values()];
}
// Only carry local display choices between snapshots of the same report section.
// Never replay user actions or copy editable report fields into a new snapshot.
const tables=new Map();
function rememberTable(name,filters,limit,redraw){
 const controls=()=>[...filters.querySelectorAll('input[type=search],select')];
 tables.set(name,{
  read:()=>({visible:limit(),values:controls().map(control=>control.value)}),
  restore:({visible,values})=>{
   controls().forEach((control,i)=>{
    const value=values[i];
    if(value!=null&&(!control.options||[...control.options].some(o=>o.value===value)))control.value=value;
   });
   redraw(visible);
  }
 });
}
function pagedTablePanel(name,intro,headers,items,row,tableClass=''){
 $('#content').insertAdjacentHTML('beforeend',panel(name,`${intro}<div class="filters"><input class="page-search" type="search" placeholder="Filter records…" aria-label="Filter ${esc(name)}"></div><p class="page-count"></p><div class="page-results"></div><button class="page-more" type="button">Show 40 more</button>`));
 const section=$('#content').lastElementChild,more=section.querySelector('.page-more'),search=section.querySelector('.page-search');
 let limit=40;
 function render(){
  const term=search.value.trim().toLowerCase();
  const matches=term?items.filter(item=>JSON.stringify(item).toLowerCase().includes(term)):items;
  section.querySelector('.page-count').textContent=`Showing ${Math.min(limit,matches.length)} of ${matches.length} matching records (${items.length} total)`;
  const markup=table(headers,matches.slice(0,limit).map(row));
  section.querySelector('.page-results').innerHTML=tableClass?markup.replace('<table>','<table class="'+tableClass+'">'):markup;
  formatReportText(section.querySelector('.page-results'));
  more.hidden=matches.length<=limit;
 }
 rememberTable(name,section.querySelector('.filters'),()=>limit,n=>{limit=n;render()});
 search.oninput=()=>{limit=40;render()};more.onclick=()=>{limit+=40;render()};render();
}
function auditCases(cases){
 $('#content').insertAdjacentHTML('beforeend',panel('Route audit cases',`<p>Contract expectations and code observations are linked by path shape and handler span. All validation states remain untested.</p><div class="filters"><input type="search" placeholder="Filter routes, methods or ideas…" aria-label="Filter route audit cases"><select aria-label="Filter association"><option value="">All associations</option>${[...new Set(cases.map(c=>c.evidence_association))].sort().map(v=>`<option value="${esc(v)}">${esc(v.replaceAll('_',' '))}</option>`).join('')}</select></div><p class="case-count"></p><div class="case-results"></div><button class="case-more" type="button">Show 40 more cases</button>`));
 const section=$('#content').lastElementChild,input=section.querySelector('input'),select=section.querySelector('select'),more=section.querySelector('.case-more');
 let limit=40;
 function render(){
  const term=input.value.toLowerCase(),association=select.value;
  const rows=cases.filter(c=>(!association||c.evidence_association===association)&&JSON.stringify(c).toLowerCase().includes(term));
  section.querySelector('.case-count').textContent=`Showing ${Math.min(limit,rows.length)} of ${rows.length} matching cases (${cases.length} total)`;
  more.hidden=rows.length<=limit;
  section.querySelector('.case-results').innerHTML=table(['Case','Observed code','Invariants and tests'],rows.slice(0,limit).map(c=>[
   esc(c.method+' '+c.path)+'<small>'+esc(c.id)+'</small>',
   esc(c.evidence_association.replaceAll('_',' '))+'<small>'+esc(c.guard_ids.length)+' guard indicators · '+esc((c.input_ids||[]).length)+' input indicators · '+esc(c.data_asset_ids.length)+' data access points · '+esc(c.flow_ids.length)+' static paths · '+esc((c.scanner_leads||[]).length)+' scanner leads</small>',
   `<details><summary>${esc(c.invariants.length)} invariants · ${esc(c.attack_ideas.length)} test ideas</summary>${c.invariants.map(i=>`<p>${esc(i.statement)} <small>${esc(i.kind)} · ${esc(i.validation_state)}</small></p>`).join('')}${c.attack_ideas.map(i=>`<p>${esc(i.class)}: ${esc(i.step)}</p>`).join('')}${(c.scanner_leads||[]).map(lead=>`<p>Scanner lead ${esc(lead.finding_id)} · ${esc(lead.association.replaceAll('_',' '))} · unverified</p>`).join('')}${c.unknowns.map(u=>`<p class="note">${esc(u)}</p>`).join('')}</details>`
  ]));
 }
 rememberTable('Route audit cases',section.querySelector('.filters'),()=>limit,n=>{limit=n;render()});
 input.oninput=select.onchange=()=>{limit=40;render()};more.onclick=()=>{limit+=40;render()};render();
}
function agentReferencePanel(research){
 if(research.context||!research.suggested_plan)return '';
 if(!Array.isArray(research.agent_references))return panel('References supplied to Agent',blank('The report does not identify which references were supplied.'));
 return panel('References supplied to Agent',table(['No.','Document'],research.agent_references.map((item,i)=>[i+1,referenceLink(item.url,item.title||item.url)])));
}
function plan(){
 const prose=text=>`<div class="prose">${esc(text)}</div>`;
 let out=panel('Local review scope',prose(d.scope));
 if(r.selection){
  const {applied,scores}=r.selection;
  const names=new Set([...Object.keys(applied||{}),...Object.keys(scores||{})]);
  const rows=[...names].map(name=>[esc(name.replaceAll('_',' ')),
   Number.isFinite(scores?.[name])?scores[name].toFixed(3):'Unavailable',
   typeof applied?.[name]==='boolean'?(applied[name]?'Yes':'No'):'Unrecorded']);
  out+=panel('Additional checks',rows.length?table(['Check','Relevance','Applied'],rows)+
   blank('See Evidence for the checks applied to each language. Additional observations appear in Evidence.'):
   blank('Check details were not recorded.'));
 }
 if(r.triage&&d.inventory.rust_files)out+=panel('Review queue',prose(r.triage.active+' active · '+r.triage.suppressed+' filtered. All raw matches count toward the local verdict.')+(r.triage.test_unwrap_probability!=null?blank('Estimated false positive probability for test-only unwrap and expect calls is '+r.triage.test_unwrap_probability.toFixed(3)+'. Filtering starts at 0.95.'):''));
 if(r.index){
  const {indexed,mode,omitted,matches}=r.index;
  const summary=savedCount(indexed)+' windows indexed'+(mode?' by '+mode:'')+' · '+savedCount(omitted)+' omitted';
  const rows=Array.isArray(matches)?matches.map(m=>[
   m.id==null?'—':'#'+esc(m.id),esc(m.file||'Location unavailable')+
    (m.first!=null?' · '+esc(m.first)+(m.last!=null?'–'+esc(m.last):''):'')+
    (m.features?'<small>'+esc(m.features)+'</small>':''),
   esc(r.queries?.[m.query-1]||'Unrecorded'),Number.isFinite(m.cosine)?m.cosine.toFixed(3):'—'
  ]):null;
  out+=panel('Related code',prose(summary)+(rows?table(['Region','Location','Search query','Cosine'],rows):
   blank('Match details were not recorded.')));
 }
 if(r.orchestrator_model)out+=panel('Orchestrator route',prose([r.orchestrator_model,r.routing?.outcome,r.routing?.route].filter(Boolean).join(' · ')));
 for(const [label,text] of [['Stack analysis',r.stack_analysis],['Agent recommendations',advice.withheld.length?'':r.suggested_plan],['Orchestrator methodology',r.methodology]]){
  if(text)out+=panel(label,prose(text.replaceAll('**','').replace(/^#+ +/gm,'')));
 }
 out+=recommendations()+documentation();
 out+=agentReferencePanel(r);
 if(d.advisory_scores)out+=panel('Advisory scores',table(['Evidence signal','Estimate'],Object.entries(d.advisory_scores).map(([k,v])=>[esc(k.replaceAll('_',' ')),v==null?'Unavailable':v.toFixed(3)]))+blank('These scores describe supplied evidence. They do not measure exploitability.'));
 return out;
}
/*TRACE*/
/*BUGS*/
/*QUALITY*/
/*CONTEXT*/
/*ECONOMY*/
/*WORKFLOW*/
const activity=savedActivity(d);
if(!isAws&&(d.trace?.length||activity.count||d.billing?.known_usd>0||d.billing?.unpriced_requests>0))nav.cost="Cost & impact";
/*AWS*/
// Preserve keyboard focus across route changes. The narrow layout uses the
// same set of sections in a native picker, including custom report sections.
const sectionsNav=$('nav');
const sectionPicker=document.createElement('select');
sectionPicker.id='section-picker';
sectionPicker.setAttribute('aria-label','Review section');
sectionPicker.onchange=()=>{location.hash=sectionPicker.value};
sectionsNav.replaceChildren();
for(const [key,label] of Object.entries(nav)){
 const link=document.createElement('a');
 link.href='#'+key;
 link.innerHTML=icon(key);
 link.append(String(label));
 sectionsNav.append(link);
 sectionPicker.add(new Option(label,key));
}
function selectSection(key){
 sectionPicker.value=key;
 const active=sectionsNav.querySelector('a[aria-current]');
 const next=sectionsNav.querySelector(`a[href="#${key}"]`);
 if(active===next)return;
 active?.removeAttribute('aria-current');
 next.setAttribute('aria-current','page');
}
function route(){
 tables.clear();
 if(reader.open)reader.close();
 reader.onchange=null;
 reader.onclose=null;
 clearInterval(timer);timer=null;const [hash,step,kind,...findingParts]=location.hash.slice(1).split('/'); const key=Object.hasOwn(nav,hash)?hash:'overview';
 selectSection(key);
 $('#section').textContent=nav[key];document.title=nav[key]+' · '+d.project+' · Cyberplexity';
 const requestLabel=activityLabel(activity,d.billing);
 const hero=`<div class="hero">${key==='overview'&&!isAws?wave():''}${badge(isAws?'Read-only configuration audit':displayVerdict,isAws||d.decision!=='no_flags_in_checked_evidence'||Boolean(audit))}<h1>${key==='overview'&&hasWorkflow?'Perplexity-Powered Security Workflow':key==='overview'?'Review overview':esc(nav[key])}</h1><p>${esc(date)} &nbsp; · &nbsp; ${isAws?'AWS configuration review':mode+' review'} &nbsp; · &nbsp; ${isAws?esc(aws.findings.length)+' findings recorded':esc(requestLabel)}</p></div>`;
 $('#content').innerHTML=hero;
 if(isAws){$('#content').insertAdjacentHTML('beforeend',awsPage(key,step));formatReportText($('#content'));window.scrollTo(0,0);return;}
 if(['overview','plan','sources'].includes(key))$('#content').insertAdjacentHTML('beforeend',adviceNotice(key));
 if(key==='workflow')$('#content').insertAdjacentHTML('beforeend',perplexityWorkflow());
 if(key==='quality')showQuality();
 if(key.startsWith('section:'))$('#content').insertAdjacentHTML('beforeend',specialistSection(key.slice(8)));
 if(key==='security'){
  const review=d.security_review, sev=review.risk_summary?.unverified_by_reported_severity||{};
  const checkedCount=review.scope?.source_files_checked;
  if(checkedCount!=null)$('#content').insertAdjacentHTML('beforeend',panel('Scanner scope and limits',`<p>${esc(securitySummaryText(review))}</p><p>Scanner-reported severity (raw signals): ${Object.entries(sev).sort((a,b)=>(severityOrder[a[0]]??6)-(severityOrder[b[0]]??6)).map(([k,v])=>neutralBadge(k+' '+v)).join(' ')}</p><p>${fmt(checkedCount)} ${checkedCount===1?'file':'files'} checked · ${fmt(review.scope.unreadable_files)} incomplete analyses · ${fmt(review.scope.imported_reports?.length)} scanner reports. Scanner ratings do not establish exploitability.</p>`));
  const scannerScopes=review.scanner_execution?.scanner_scopes||[];
  if(scannerScopes.length){
   const rows=scannerScopes.map(s=>[esc(s.tool||'scanner')+(s.tool_version?'<small>'+esc(s.tool_version)+'</small>':''),badge(scannerScopeLabel(s),s.state!=='completed'||Boolean(s.reported_errors)),esc(scannerScope(s.scope)||s.lockfile||s.language||'Run scope not supplied'),esc(scannerScopeDetail(s))+(s.reported_errors?'<small>'+fmt(s.reported_errors)+' scanner errors reported</small>':'')+(s.receipt_origin==='operator_supplied_unverified'?'<small>Operator supplied run receipt</small>':'')]);
   $('#content').insertAdjacentHTML('beforeend',panel('Imported scanner scopes',`<p class="sub">Run status and scope are shown when execution receipts exist. A scanner report alone establishes only its parsed signals. Completed scans still need source triage.</p>${table(['Tool','Execution','Scope','Results'],rows)}`));
  }
  const scannerRuns=review.scanner_execution_addenda||[];
  for(const [index,run] of [...scannerRuns.entries()].reverse()){
   const scopes=run.scanner_execution?.scanner_scopes||[];
   const valid=scopes.filter(s=>['completed','nonzero_exit'].includes(s.state)&&s.json_valid===true).length;
   const ordered=[...scopes].sort((a,b)=>(a.state==='completed'||a.state==='nonzero_exit'?0:1)-(b.state==='completed'||b.state==='nonzero_exit'?0:1));
   const rows=ordered.map(s=>[esc(s.tool||'scanner'),esc(scannerScope(s.scope)||s.lockfile||s.language||'Run scope not supplied'),badge(scannerScopeLabel(s),s.state!=='completed'||s.json_valid!==true),esc(scannerScopeDetail(s))]);
   const counts=[];
   if(run.raw_codeql_signals!=null)counts.push(`${fmt(run.raw_codeql_signals)} CodeQL signals`);
   if(run.imported_unique_signals!=null)counts.push(`${fmt(run.imported_unique_signals)} new signals imported`);
   if(run.overlapping_existing_signals!=null)counts.push(`${fmt(run.overlapping_existing_signals)} overlapping signals kept once`);
   const importText=counts.join(' · ')||'Execution receipts are separate from earlier imported signals.';
   const rest=rows.length>8?`<details>${disclosure('Additional scanner scopes',rows.length-8,'signal')}${table(['Tool','Scope','Execution','Detail'],rows.slice(8))}</details>`:'';
   const heading=index===scannerRuns.length-1?'Latest pinned scanner run':`Earlier pinned scanner run · ${index+1}`;
   $('#content').insertAdjacentHTML('beforeend',panel(heading,`<p>${fmt(valid)}/${fmt(scopes.length)} scopes produced valid reports. ${esc(importText)}</p>${table(['Tool','Scope','Execution','Detail'],rows.slice(0,8))}${rest}`));
  }
  const sourceCount=review.coverage?.source?.checked;
  if(sourceCount!=null)$('#content').insertAdjacentHTML('beforeend',panel('Coverage and limits',`<p>Source: ${fmt(sourceCount)} ${sourceCount===1?'file':'files'} checked, ${fmt(review.coverage.source.parsed)} parsed, ${fmt(review.coverage.source.unreadable)} incomplete analyses. Runtime: ${esc(review.coverage.runtime?.state?.replaceAll('_',' ')||'not recorded')}.</p><p>${esc((review.limitations||[]).join(' '))}</p>`));
  const campaigns=[review.perplexity_audit,...(review.audit_addenda||[])].filter(Boolean);
  const latestAudit=campaigns.at(-1);
  for(const [index,a] of [...campaigns.entries()].reverse()){
   const c=a.coverage||{};
   const cloud=a.execution_environment==='perplexity_agent_sandbox',computer=a.execution_environment==='perplexity_computer_sandbox';
   const visits=areaHistory(a.areas||[]);
   const areaRow=history=>{
    const [x,...earlier]=history,visitsCount=history.length;
    const pathsCount=cloud||computer?x.source_paths_mentioned_in_sandbox?.length||0:x.tool_summary?.read_paths?.length||0;
    const observed=pathsCount?`${fmt(pathsCount)} ${pathsCount===1?'path':'paths'} observed · lines not measured`:'No area paths observed';
    const state=x.state==='failed'?'failed':!pathsCount?'no reads recorded':x.gaps?.length?'partially sampled':'sampled · no gaps recorded';
    const visit=row=>`<small>Wave ${esc(row.wave??'unknown')} · ${esc(row.state||'status unavailable')}</small>${(row.invariants||[]).map(item=>`<p>${esc(item)}</p>`).join('')}${(row.gaps||[]).map(item=>`<p class="note warn">Gap: ${esc(item)}</p>`).join('')}`;
    const prior=earlier.length?`<details>${disclosure('Previous visits',earlier.length,'inventory')}${earlier.map(visit).join('')}</details>`:'';
    return [`<details><summary>${esc(x.prefix)} · ${fmt(visitsCount)} ${visitsCount===1?'visit':'visits'}</summary>${visit(x)}${prior}</details>`,badge(state,x.state==='failed'||x.gaps?.length>0||pathsCount===0),cloud||computer?esc(observed):fmt(pathsCount)+' files · '+fmt(x.tool_summary?.unique_lines_read||0)+' lines',fmt(x.gaps?.length||0)+' gaps'];
   };
   const validation=a.validation||{};
   const knownTotal=knownAreaTotal(c.areas_discovered,c.areas_touched||0);
   const areaText=knownTotal!==null?`${fmt(c.areas_touched||0)}/${fmt(knownTotal)} areas sampled`:`${fmt(c.areas_touched||0)} areas sampled; repository-wide count not enumerated`;
   const notSampled=knownTotal===null?'not-sampled area count unknown':`${fmt(Math.max(0,knownTotal-(c.areas_touched||0)))} areas not sampled`;
   const openGaps=(a.uncovered_areas||[]).length+(a.areas||[]).reduce((n,area)=>n+(area.gaps||[]).length,0);
   const title=a===latestAudit?'Latest Perplexity audit campaign':'Earlier '+auditLabel(a)+' · '+(index+1);
   const contrast=a===latestAudit?'':esc(inventoryContrast(a,latestAudit));
   const limits=a.uncovered_areas||[];
   const notes=limits.length?`<details>${disclosure('Recorded coverage limits',limits.length,'flag')}<ul>${limits.map(note=>`<li>${esc(note)}</li>`).join('')}</ul></details>`:'';
   const summary=`<p>Wave ${fmt(a.wave)} · ${esc(readableState(a.state||a.status))}. ${esc(auditPathText(a))}; ${areaText}; ${esc(attemptedAreasText(c))}; ${notSampled}. ${fmt(openGaps)} gap records across all visits. Validation: ${esc(readableState(validation.state||c.runtime_validation))}.${contrast}</p>${notes}`;
   if(visits.length)pagedTablePanel(title,summary,['Area','Latest state','Latest reads','Latest gaps'],visits,areaRow);
   else $('#content').insertAdjacentHTML('beforeend',panel(title,summary));
  }
  if(review.threat_model){
   const tm=review.threat_model;
   $('#content').insertAdjacentHTML('beforeend',panel('Threat model from code queries',`<p>${fmt(tm.engine.scanned_files)} files scanned with ${esc(tm.engine.name)} · ${fmt(tm.entry_points.length)} route indicators · ${fmt((tm.inputs||[]).length)} input indicators · ${fmt(tm.role_model.guard_indicators.length)} role checks · ${fmt(tm.data_assets.length)} data access points · ${fmt(tm.data_flows.length)} bundled threat-query paths. Imported scanner paths appear in scanner evidence below.</p>${tm.shared_code_context?`<p>${fmt(tm.shared_code_context.windows)} source windows (${fmt(tm.shared_code_context.source_bytes)} bytes) and ${fmt(tm.shared_code_context.overview_chars)} README characters shared with Perplexity; ${fmt(tm.shared_code_context.omitted)} excerpts omitted. Raw excerpts are absent from this report's trace.</p>`:''}<p>${esc(tm.limitations.join(' '))}</p>`));
   if(tm.repository_investigation){const inv=tm.repository_investigation;$('#content').insertAdjacentHTML('beforeend',panel('Repository investigation',`<p>${esc(inv.summary||'No summary returned.')} ${badge((inv.state||'unknown').replaceAll('_',' '),true)}</p><p>${esc(inv.tool_calls)} read-only calls · ${esc(inv.shared_bytes)} context bytes shared · ${esc((inv.read_paths||[]).length)} files read</p>`+table(['Source lead','Question'],(inv.leads||[]).map(x=>[esc(x.path+':'+x.line),esc(x.question)]))));}
   if(tm.audit_cases?.length)auditCases(tm.audit_cases);
   pagedTablePanel('Entry points, inputs and role indicators','<p>Static code indicators; use the page controls to inspect more.</p>',['Kind','Location','Observed expression'],[...tm.entry_points,...(tm.inputs||[]),...tm.role_model.guard_indicators],p=>[esc(p.kind),esc(p.location.file)+':'+esc(p.location.line),esc(p.route||p.role||p.handler||p.query_id)]);
   if(tm.agent_query_plan)$('#content').insertAdjacentHTML('beforeend',panel('Agent query investigation',`<p>${esc((tm.agent_query_plan.execution||'unknown').replaceAll('_',' '))} · ${esc(tm.agent_query_plan.queries?.length||0)} selected queries. Suggested gaps are unverified.</p>${tm.agent_query_plan.gaps?.length?`<p>${tm.agent_query_plan.gaps.map(esc).join('</p><p>')}</p>`:''}${tm.agent_query_plan.adjustments?.length?`<p>${tm.agent_query_plan.adjustments.map(esc).join('</p><p>')}</p>`:''}`));
   $('#content').insertAdjacentHTML('beforeend',panel('Input-to-sink paths',table(['Location','Source → sink','State'],tm.data_flows.map(p=>[esc(p.location.file)+':'+esc(p.location.line),esc((p.flow_trace?.source||'?')+' → '+(p.flow_trace?.sink||'?'))+'<small>'+esc(p.query_id)+'</small>',esc(p.state)]))));
   if(tm.query_observations?.length)$('#content').insertAdjacentHTML('beforeend',panel('Additional code query matches',table(['Location','Query','Observation'],tm.query_observations.map(p=>[esc(p.location.file)+':'+esc(p.location.line),esc(p.query_id),esc(p.message)]))));
   if(tm.agent_analysis){const a=tm.agent_analysis;$('#content').insertAdjacentHTML('beforeend',panel('Audit hypotheses',`<p>${esc(a.summary)} ${badge(a.state,true)}</p>`+table(['Invariant or attack idea','Basis','Validation'],[...a.invariants,...a.attack_ideas].map(x=>[esc(x.statement),esc(x.basis_ids.join(', ')),esc(x.validation_step)]))));}
  if(tm.source_trace?.traces?.length){
   const rows=tm.source_trace.traces.map(t=>[esc('H'+(t.idea_index+1))+'<small>'+esc(t.state.replaceAll('_',' '))+'</small>',badge(t.assessment.replaceAll('_',' '),true),esc(t.flow||t.assessment_reason||'No checked path')+'<small>'+t.references.length+' checked lines · '+t.references_rejected+' rejected references</small>']);
   $('#content').insertAdjacentHTML('beforeend',panel('Agent source traces',`<p>${esc(tm.source_trace.traced_ideas||rows.length)} of ${esc(tm.source_trace.total_ideas||rows.length)} global ideas traced in this pass. Read-only source interpretations; control flow and exploitability still require review.</p>${table(['Idea','Assessment','Path'],rows)}<p class="sub">${esc(tm.source_trace.tool_summary?.tool_calls||0)} repository tool calls across ${esc(tm.source_trace.tool_summary?.idea_sessions||0)} ideas. Line quotes were checked locally.</p>`));
  }
  }
  if(review.api_specs){
   const specs=review.api_specs;
   const files=table(['Contract file','Format','Extraction','Operations'],specs.files.map(f=>[
    esc(f.file),esc(f.format||'unknown'),esc((f.parse_state||'unknown').replaceAll('_',' ')),esc(f.operations||0)
   ]));
   const row=o=>{
    const inputs=(o.inputs||[]).map(i=>i.name||i.message_type||i.schema_ref||'').filter(Boolean);
    const shown=inputs.slice(0,4),remaining=inputs.slice(4);
    const inputCell=esc(shown.join(', '))+(remaining.length?`<details><summary>+${fmt(remaining.length)} more inputs</summary><small>${esc(remaining.join(', '))}</small></details>`:'');
    return [
    esc(o.file)+'<small>'+esc(o.format)+'</small>','<span class="operation-path" title="'+esc(o.method+' '+o.path)+'">'+esc(o.method+' '+o.path)+'</span>',
    esc(o.auth_declaration)+(o.security?.length?'<small>'+esc(o.security.join(', '))+'</small>':''),
    inputCell,
    esc(o.match_state.replaceAll('_',' '))+'<small>Method: '+esc((o.method_assessment||'unknown').replaceAll('_',' '))+'</small>'
   ]};
   const note=`<p>${esc(specs.files.length)} spec files · ${esc(specs.operations.length)} declared operations. A route match compares path shapes only. ${specs.limited?'Discovery limit reached.':''}</p>`;
   const errors=specs.errors?.length?'<p>'+esc(specs.errors.join('; '))+'</p>':'';
   pagedTablePanel('Repository API contracts',note+errors+files,['Contract','Operation','Auth declaration','Inputs','Code route'],specs.operations,row,'contract-operations');
  }
  if(review.breachloom_validation){
   const v=review.breachloom_validation;
   const limits=v.audit_limitations?.length?`<details>${disclosure('Audit limitations',v.audit_limitations.length,'flag')}<ul>${v.audit_limitations.map(x=>`<li>${esc(x)}</li>`).join('')}</ul></details>`:'';
   const note=`<p>Breachloom audit ${esc(v.audit_id)} · ${esc(v.audit_status)}${v.audit_outcome?' · '+esc(v.audit_outcome.replaceAll('_',' ')):''} · ${fmt(v.findings?.length)} imported findings${v.partial?' · partial export':''}. Statuses are reported by Breachloom; source IDs are linked through exact finding attributes or the verified import receipt.</p>${limits}`;
   $('#content').insertAdjacentHTML('beforeend',panel('Breachloom validation',note+runtimeItems(review)));
   if(v.related_project_findings?.length){
    const relatedTable=runtimeItems(review,true);
    $('#content').insertAdjacentHTML('beforeend',panel(relatedHeading(review),`<p class="sub">These findings belong to other assessments in the same Breachloom project. Assessment outcome and evidence may differ; inspect each before remediation.</p>${relatedTable}`));
   }
  }
  if(review.research?.local_sources){const local=review.research.local_sources;$('#content').insertAdjacentHTML('beforeend',panel('Local report research',`<p>Query: ${esc(local.query)} · ${esc(local.hits.length)} retrieved passages. These are reference material, not evidence of a finding.</p>`+table(['Source','Score','Passage'],local.hits.map(h=>[esc(h.source)+(h.page?'<small>Page '+esc(h.page)+'</small>':''),esc(h.score),esc(h.text)]))));}
  if(review.findings?.length)list('Findings to validate',review.findings.filter(f=>f.triage?.disposition!=='dismissed_after_source_review').sort((a,b)=>(b.category==='perplexity_source_audit')-(a.category==='perplexity_source_audit')),o=>o.category,rows=>table(['Finding','Reported severity','Evidence and next step'],rows.map(o=>[esc(o.id)+' · '+esc(plainScannerMessage(o.title))+'<small>'+esc(o.category==='sca'?'Package '+(o.evidence?.[0]?.dependency?.package||o.location?.package||'unknown'):o.location?.file||'Location not recorded')+(o.category!=='sca'&&o.location?.line?':'+o.location.line:'')+'</small>',badge(o.severity,true)+'<small>'+esc(o.category==='perplexity_source_audit'?'Source candidate':(o.evidence?.[0]?.tool||'Scanner')+' signal')+' · '+esc(o.reported_severity)+'</small>',`<details><summary>${esc(o.validation.state.replaceAll('_',' '))} · ${esc(o.reachability.replaceAll('_',' '))}</summary><p>${esc(o.evidence.map(e=>e.id+' · '+e.tool+' '+e.rule+': '+plainScannerMessage(e.message)).join('; '))}</p>${o.evidence.some(e=>e.flow_steps?.length)?'<p>Static path: '+esc(o.evidence.flatMap(e=>e.flow_steps||[]).map(x=>x.file+':'+x.line).join(' → '))+'</p>':''}<p>${esc(o.validation_step)}</p><p>Impact: ${esc(o.impact)}</p></details>`])));
 }
 if(key==='bugs')showBugs(step);
 if(key==='run')transcript(Number(step));
 if(key==='cost')$('#content').insertAdjacentHTML('beforeend',costs());
 if(key==='overview')$('#content').insertAdjacentHTML('beforeend',overview()+economyPanel());
 if(key==='economy')$('#content').insertAdjacentHTML('beforeend',economyPanel(true));
 if(key==='plan')$('#content').insertAdjacentHTML('beforeend',plan());
 if(key==='evidence')$('#content').insertAdjacentHTML('beforeend',sectionSelectionPanel()+diagnosticsPanel()+languageCoverage(true));
 if(key==='evidence')list('Checks and tests',events,o=>o.status==="matched"?o.kind:o.status,eventTable);
 if(key==='inventory')list('Components',components,o=>o.kind,rows=>table(['Component','Version','Type'],rows.map(o=>[esc(o.name)+'<small>'+esc(o.manifest)+'</small>',esc(o.version)||'—',esc(o.kind)])));
 if(key==='sources'&&(r.context||r.targeted_refreshes?.length))$('#content').insertAdjacentHTML('beforeend',documentation());
 if(key==='sources')list('Sources',refs,o=>o.source_kind||(referenceURL(o.url)?.hostname||'Unavailable'),rows=>table(['Reference','Type','Domain','Batch'],rows.map(o=>[`${referenceLink(o.url,o.title||o.url)}`,esc((o.source_kind||'documentation').replaceAll('_',' ')),esc((referenceURL(o.url)?.hostname||'Unavailable')),savedCount(o.batch)])));
 formatReportText($('#content'));
 window.scrollTo(0,0);
 if(key==='bugs'&&step==='finding')focusRiskFinding(kind,findingParts.join('/'));
}
$('#project').textContent=d.project;
$('#scope').textContent=d.scope;
$('#cube').innerHTML=icon('inventory');
$('#theme').innerHTML=icon(document.documentElement.classList.contains('dark')?'sun':'moon');
$('#theme').onclick=()=>{$('#theme').innerHTML=icon(document.documentElement.classList.toggle('dark')?'sun':'moon')};
if(!$('#save').querySelector('svg'))$('#save').insertAdjacentHTML('afterbegin',icon('save'));
$('#save').onclick=()=>{
 downloadJson(d,'cyberplexity-report.json');
 setReviewEdited(false);
 if($('#changes'))$('#changes').textContent='Export requested. Keep the downloaded JSON for the next review.';
};
function downloadJson(data,name){
 const link=document.createElement('a');
 link.href=URL.createObjectURL(new Blob([reportJson(data,2)],{type:'application/json'}));
 link.download=name;link.click();setTimeout(()=>URL.revokeObjectURL(link.href),1000);
};
$('#section').after(sectionPicker);
document.body.append(reader);
// A section may depend on optional fields absent from an older report.
// Keep navigation and the in-memory export usable if that section fails.
function showSectionError(){
 clearInterval(timer);timer=null;
 tables.clear();
 if(reader.open)reader.close();
 $('#content').innerHTML='<div class="hero" role="alert"><h1>Section unavailable</h1><p>This section could not be displayed. Choose another section or use Export JSON to keep a copy of the report.</p></div>';
 window.scrollTo(0,0);
}
window.onhashchange=()=>{
 try{route()}catch{showSectionError()}
};
// The live viewer re-runs this script with a newer report; it calls teardown first.
window.cyberplexityApp={
 showSectionError,
 edited:()=>reviewEdited,revision:()=>reviewRevision,playing:()=>Boolean(timer),
 view:()=>[...tables].map(([name,table])=>[name,table.read()]),
 snapshot:()=>reportJson(d),
 restore(view,edited=false){
  for(const [name,state] of view)tables.get(name)?.restore(state);
  if(edited)setReviewEdited(true);
 },
 teardown(){
  setReviewEdited(false);clearInterval(timer);timer=null;
  if(reader.open)reader.close();
  reader.remove();
  sectionPicker.remove();
  window.onhashchange=null;
  $('#content').onclick=$('#save').onclick=$('#theme').onclick=null;
 }
};
// Let the caller handle initial failures. The live viewer can roll back to a
// previous snapshot, while a standalone export has only this document.
route();
};
// Standalone HTML and older viewer pages already contain the report. The
// current viewer loads this script once before supplying the first snapshot.
if(document.getElementById('data')?.textContent)window.renderCyberplexityReport();
