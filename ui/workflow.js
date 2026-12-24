function priorReportNote(impact){
 const {supported_candidates:total,supported_without_public_estimate:unscored}=impact;
 if(!Number.isInteger(total)||!Number.isInteger(unscored)||!total)return '';
 return `${fmt(total-unscored)}/${fmt(total)} leads with a prior-report estimate`;
}
function savedCampaigns(review){
 const seen=new Set();
 return [review.perplexity_audit,...(review.audit_addenda||[])].filter(run=>{
  if(!run)return false;
  const marker=run.ledger_sha256||run.api_events?.find(event=>event.stage==='inventory')?.response_id;
  if(!marker)return true;
  if(seen.has(marker))return false;
  seen.add(marker);
  return true;
 });
}

// Older receipts have an endpoint but no component. An unfamiliar event is
// kept separate so it cannot inflate a known component's activity.
const usageComponents=new Map([['agent','Agent'],['responses','Agent'],['search','Search'],['embeddings','Embeddings'],
  ['context','Context'],['decisions','Decisions'],['orchestrator','Orchestrator']]);
function recordedComponent(event){
 const endpoint=String(event.endpoint||event.path||'').toLowerCase().split('?')[0].replace(/^\/+|\/+$/g,'');
 const parts=endpoint.split('/'),name=parts.at(-1);
 if(endpoint==='local'||endpoint==='forge')return 'Local';
 if(parts.includes('orchestrator'))return 'Orchestrator';
 const tool=usageComponents.get(String(event.component||'').toLowerCase())||usageComponents.get(name);
 if(tool)return tool;
 return /^(semgrep|tracker)(:|$)/.test(event.stage||'')?'Local':'Unknown';
}

function savedActivity(report){
 const trace=report.trace||[];
 const auditEvents=savedCampaigns(report.security_review||{}).flatMap(run=>run.api_events||[]);
 let unpriced=false;
 const group=events=>{
  const result={};
  for(const event of events){
   const name=recordedComponent(event);
   (result[name]||=[]).push(event);
   if(name!=='Local'&&name!=='Unknown'&&eventPrice(event)===undefined)unpriced=true;
  }
  return result;
 };
 const auditBy=group(auditEvents),baseline=group(trace);
 const all=name=>[...(baseline[name]||[]),...(auditBy[name]||[])];
 const byComponent=name=>name==='Agent'?baseline.Agent||[]:all(name);
 const other=all('Unknown').length,local=all('Local').length;
 const count=trace.length+auditEvents.length-other-local;
 const untraced=Math.max(0,(Number.isInteger(report.requests_attempted)?report.requests_attempted:0)-trace.length);
 return {trace,auditEvents,auditBy,byComponent,count,untraced,unpriced,other,local};
}

function activityLabel(activity,billing){
 const {count,untraced,other}=activity;
 const parts=[];
 if(count)parts.push(`${fmt(count)} API ${count===1?'call':'calls'} recorded`);
 if(untraced)parts.push(`${fmt(untraced)} ${untraced===1?'attempt':'attempts'} without trace`);
 if(other)parts.push(`${fmt(other)} unclassified ${other===1?'event':'events'}`);
 if(!parts.length)parts.push('API calls not recorded');
 if(billing?.unpriced_requests>0||activity.unpriced)parts.push('cost partly unreported');
 return parts.join(' · ');
}

function workflowFacts(){
 const review=d.security_review||{},source=latestSourceAudit(review);
 const {trace,auditEvents,auditBy,byComponent}=activity;
 const impact=source?.tool_impact||null;
 const current=review.breachloom_validation?.findings||[],related=review.breachloom_validation?.related_project_findings||[];
 const candidates=auditRows(review,'source_supported_candidates');
 const links=new Set((r.references||[]).map(item=>item.url).filter(Boolean));
 const candidateUrls=candidate=>new Set((candidate.references||[]).flatMap(ref=>[ref.url,ref.source_url]).filter(Boolean));
 const linked=candidates.filter(candidate=>[...candidateUrls(candidate)].some(url=>links.has(url)));
 return {trace,auditEvents,auditBy,impact,byComponent,review,source,current,related,candidates,linked,
  search:byComponent('Search'),context:byComponent('Context'),embeddings:byComponent('Embeddings'),
  decisions:byComponent('Decisions'),agent:byComponent('Agent'),orchestrator:byComponent('Orchestrator'),
  contextAccepted:r.context?.accepted,sourceCount:(r.references||[]).length,
  indexed:r.index?.indexed,knownCost:d.billing?.known_usd,unpriced:d.billing?.unpriced_requests||0};
}
function workflowCards(f){
 if(isAws){
  const research=d.aws_audit.public_methodology||{},queries=research.queries||[],results=research.results||[];
  const unrecorded='API calls not recorded';
  return [
   {id:'local',owner:'Cyberplexity',name:'Local harness',calls:null,metric:`${Object.keys(d.aws_audit.accounts).length} accounts`,result:'Read-only AWS evidence projected into this report'},
   {id:'search',owner:'Perplexity',name:'Search',calls:null,metric:`${queries.length} queries`,result:`${results.length} public methodology results supplied`,note:'Search API call trace not recorded'},
   {id:'context',owner:'Perplexity',name:'Context',calls:null,metric:'Unrecorded',result:unrecorded},
   {id:'embeddings',owner:'Perplexity',name:'Embeddings',calls:null,metric:'Unrecorded',result:unrecorded},
   {id:'decisions',owner:'Perplexity',name:'Decisions',calls:null,metric:'Unrecorded',result:unrecorded},
   {id:'orchestrator',owner:'Perplexity',name:'Orchestrator',calls:null,metric:'Unrecorded',result:unrecorded},
   {id:'agent',owner:'Perplexity',name:'Agent',calls:null,metric:'Unrecorded',result:unrecorded}
  ];
 }
 const currentCounts=Object.fromEntries(['confirmed','proposed','rejected'].map(status=>[status,f.current.filter(item=>item.status===status).length]));
 const sampled=f.source?.coverage?.areas_touched,total=knownAreaTotal(f.source?.coverage?.areas_discovered,sampled||0);
 const agentWave=f.auditBy.Agent||[];
 const waveNote=(name,text)=>{
  const count=(f.auditBy[name]||[]).length;
  if(!count)return '';
  const detail=f.impact?text(f.impact):'';
  return `${fmt(count)} in source waves${detail?' · '+detail:''}`;
 };
 const cards=[
  {id:'local',owner:'Cyberplexity',name:'Local harness',calls:null,metric:total===null?`${fmt(sampled||0)} areas`:`${fmt(sampled||0)}/${fmt(total)} areas`,result:'Source paths sampled',note:'Local execution'},
  {id:'search',owner:'Perplexity',name:'Search',calls:f.search.length,result:!f.sourceCount&&f.auditBy.Search?'Advisory and candidate lookups':`${f.sourceCount} ${f.sourceCount===1?'source':'sources'} retained`,note:waveNote('Search',priorReportNote)},
  {id:'context',owner:'Perplexity',name:'Context',calls:f.context.length,result:f.contextAccepted==null?(f.auditBy.Context?'Public pages read for candidates':'Acceptance unknown'):`${f.contextAccepted} passages accepted`,note:waveNote('Context',i=>`${fmt(i.supported_using_public_research??0)} supported leads used public research`)},
  {id:'embeddings',owner:'Perplexity',name:'Embeddings',calls:f.embeddings.length,result:f.indexed==null?(f.auditBy.Embeddings?'Code and docs indexed for retrieval':'Index size unknown'):`${fmt(f.indexed)} code windows`,note:waveNote('Embeddings',i=>`${fmt(i.supported_using_semantic_search??0)} supported leads used semantic search`)},
  {id:'decisions',owner:'Perplexity',name:'Decisions',calls:f.decisions.length,result:`${fmt(f.decisions.length)} ranking and triage decisions`,note:waveNote('Decisions',i=>`${fmt(i.candidates_screened_by_decisions??0)} candidates screened out`)},
  {id:'orchestrator',owner:'Perplexity',name:'Orchestrator',calls:f.orchestrator.length,result:f.auditBy.Orchestrator?'Security model, pattern plans, chains':`${f.orchestrator.length} review ${f.orchestrator.length===1?'pass':'passes'}`,note:waveNote('Orchestrator',()=>'')},
  {id:'agent',owner:'Perplexity',name:'Agent',calls:f.agent.length+agentWave.length,result:`${fmt(f.candidates.length)} source leads`,note:`${fmt(agentWave.length)} source-wave calls`}
 ];
 if(f.review.breachloom_validation)cards.push({id:'breachloom',owner:'SignalRed Breachloom',name:'Validation',calls:null,metric:`${f.related.filter(item=>item.status==='confirmed').length+currentCounts.confirmed} confirmed`,result:`${f.related.filter(item=>item.status==='confirmed').length} in other same-host assessments`,note:`Here: ${currentCounts.proposed} proposed · ${currentCounts.rejected} rejected · calls unrecorded`});
 return cards;
}
function workflowCard(card){
 const count=card.calls==null?card.metric:`${fmt(card.calls)} ${card.calls===1?'call':'calls'}`;
 return `<article class="flow-node flow-node-${card.id}"><div class="flow-node-top"><span>${esc(card.owner)}</span></div><h3>${esc(card.name)}</h3><strong>${esc(count||'—')}</strong><p>${esc(card.result)}</p>${card.note?`<small>${esc(card.note)}</small>`:''}</article>`;
}
function perplexityOverview(){
 if(!hasWorkflow)return '';
 const f=workflowFacts(),cards=workflowCards(f);
 const withBreachloom=cards.some(card=>card.id==='breachloom');
 return `<section class="flow-feature" aria-label="Tool activity"><div class="flow-map ${withBreachloom?'':'no-breachloom'}">${cards.map(workflowCard).join('')}</div></section>`;
}
function workflowUsage(f){
 const rows=[['Search',f.search,'Public source discovery'],['Context',f.context,'Page retrieval and relevance gate'],['Embeddings',f.embeddings,'Code-window indexing and retrieval'],['Decisions',f.decisions,'Check selection and routing'],['Agent',f.agent,'Planning, synthesis and repository investigation'],['Agent · source waves',f.auditBy.Agent||[],'Area discovery, challenge and final review'],['Orchestrator',f.orchestrator,'Security model, pattern plans and review guidance']];
 const max=Math.max(1,...rows.map(([,events])=>events.length));
 return `<div class="flow-usage">${rows.map(([name,events,purpose])=>{
  const {known,estimated,missing}=eventTotals(events);
  const price=!events.length?'—':missing===events.length?'Unpriced':known>0&&known<0.0001?'&lt;$0.0001':usd(known,known>=1||known===0?2:4);
  const detail=[estimated?'includes estimates':'',missing&&missing<events.length?fmt(missing)+' unpriced':''].filter(Boolean).join(' · ');
  return `<div class="flow-usage-row"><div><b>${esc(name)}</b><small>${esc(purpose)}</small></div><div class="flow-usage-track">${events.length?`<i style="width:${100*events.length/max}%"></i>`:''}</div><strong>${fmt(events.length)} ${events.length===1?'call':'calls'}</strong><span>${price}${detail?`<small>${detail}</small>`:''}</span></div>`;
 }).join('')}</div><p class="sub">Bars compare recorded calls. Prices use the saved receipts. Agent calls from source waves have their own row.${activity.local?` Excluded ${fmt(activity.local)} local or tracker ${activity.local===1?'event':'events'}.`:''}${activity.other?` ${fmt(activity.other)} ${activity.other===1?'event has':'events have'} no recognized component.`:''}</p>`;
}
function workflowPreview(items,size,label,render,list=false){
 const group=rows=>list?`<ul>${rows}</ul>`:rows;
 const preview=items.slice(0,size).map(render).join('');
 if(items.length<=size)return preview?group(preview):'';
 return group(preview)+`<details>${disclosure(label,items.length-size,'inventory')}${group(items.slice(size).map(render).join(''))}</details>`;
}
function workflowSources(f){
 const batches=r.batches||[];
 const tableRows=batches.map(batch=>[esc(batch.query),esc((batch.named_source_domains||[]).join(', ')||'Unrestricted'),fmt(batch.received),fmt(batch.added)]);
 const sources=workflowPreview(r.references||[],8,'Additional retained sources',source=>{
  let href='';try{const parsed=new URL(source.url);if(['http:','https:'].includes(parsed.protocol))href=parsed.href;}catch{}
  const title=esc(source.title||source.url||'Untitled source');
  return `<li>${href?`<a href="${esc(href)}" target="_blank" rel="noreferrer noopener">${title} ↗</a>`:title}<small>${esc(source.source_kind||'reference')}</small></li>`;
 },true);
 const gate=f.contextAccepted==null?'Context acceptance was not recorded.':`${fmt(f.contextAccepted)} passages accepted by Context from ${fmt(r.context?.candidates||0)} candidates.`;
 const attribution=f.linked.length?`${f.linked.length} source leads contain exact retained Search URLs in their references.`:'No source lead has an exact retained Search URL in its recorded references. The discovery may have shaped questions, but this export cannot prove it caused a finding.';
 return panel('Search → Context evidence gate',`<p class="flow-section-intro">Search narrows the public question space; Context decides which fetched pages can enter the Agent’s evidence set. <b>${esc(gate)}</b></p>${batches.length?table(['Targeted query','Domain','Results','Retained'],tableRows):blank('No targeted Search batches recorded.')}<div class="flow-source-foot"><div><h3>Retained sources</h3>${sources||blank('No source retained.')}</div><div><h3>Attribution check</h3><p>${esc(attribution)}</p></div></div>`);
}
function workflowOutcomes(f){
 const sourceRows=workflowPreview(f.candidates,6,'Additional records',candidate=>{
  const ref=candidate.references?.[0];const loc=ref?.path?`${ref.path}:${ref.line||''}`:'Source location not recorded';
  const verdict=!candidate._recordNumber&&f.current.find(item=>[...(item.case_ids||[]),...(item.signal_ids||[])].includes(candidate.id));
  return `<article class="flow-lead"><div><span class="flow-lead-id">${esc(candidate.id)}</span><h3>${esc(candidate.title||'Untitled source lead')}</h3><p>${esc(loc)}</p></div><span class="flow-lead-state">${esc(verdict?`Breachloom: ${verdict.status}`:'Runtime unverified')}</span></article>`;
 });
 const confirmed=f.current.filter(item=>item.status==='confirmed').length,rejected=f.current.filter(item=>item.status==='rejected').length,proposed=f.current.filter(item=>item.status==='proposed').length;
 return panel('Where insights appeared',`<p class="flow-section-intro">The Agent source campaign produced ${fmt(f.candidates.length)} source-supported leads with line references. Breachloom returned ${confirmed} confirmed, ${rejected} rejected and ${proposed} proposed verdicts for this assessment. ${fmt(confirmedRelatedCount(f.review))} confirmed findings in other same-host assessments have separate provenance.</p>${sourceRows||blank('No source-supported lead recorded.')}<a class="more" href="#bugs">Review findings and proof →</a>`);
}
function perplexityWorkflow(){
 const f=workflowFacts();
 if(isAws){
  const research=d.aws_audit.public_methodology||{},queries=research.queries||[];
  return `${perplexityOverview()}${panel('Recorded workflow evidence',`<p>Cyberplexity projected read-only AWS configuration, identity and boundary evidence into ${fmt(d.aws_audit.findings.length)} findings. The supplied public methodology contains ${fmt(queries.length)} queries. Perplexity API event traces were not retained, so the tool cards distinguish documented research from unrecorded tool calls.</p>${queries.length?table(['Public methodology query'],queries.map(query=>[esc(query)])):''}`)}`;
 }
 return `<div class="flow-page-intro"><p>Every number below comes from the saved report’s API events or evidence registry. A tool’s output is attributed to a finding only when the report records that link.</p></div>${perplexityOverview()}${panel('API usage by component',workflowUsage(f))}${workflowSources(f)}${workflowOutcomes(f)}`;
}
function riskSeverityParts(value){
 const raw=String(value||'unknown').trim();
 const match=/^(critical|high|medium|low|info)\b\s*(.*)$/i.exec(raw);
 if(!match)return {level:'unknown',note:raw==='unknown'?'':raw};
 return {level:match[1].toLowerCase(),note:match[2].replace(/^\((.*)\)$/,'$1').replace(/^[—–:-]\s*/,'').trim()};
}
function riskOverview(review){
 const validation=review.breachloom_validation||{};
 const current=numberReportRecords(validation.findings||[]),related=numberReportRecords(validation.related_project_findings||[]);
 const verdictIds=new Set(current.flatMap(item=>[...(item.case_ids||[]),...(item.signal_ids||[])]));
 const rows=[...current.filter(item=>item.status==='confirmed').map(item=>({...item,_scope:'Confirmed · this assessment',_kind:'current'})),
  ...related.filter(item=>item.status==='confirmed').map(item=>({...item,_scope:'Confirmed · other same-host assessment',_kind:'related'})),
  ...current.filter(item=>item.status==='proposed').map(item=>({...item,_scope:'Proposed · this assessment',_kind:'current'})),
  ...auditRows(review,'source_supported_candidates').filter(item=>item._recordNumber||!verdictIds.has(item.id)).map(item=>({...item,_scope:'Source lead · runtime unverified',_kind:'source'}))];
 const order={critical:0,high:1,medium:2,low:3,info:4};
 rows.sort((a,b)=>(order[riskSeverityParts(a.severity).level]??5)-(order[riskSeverityParts(b.severity).level]??5)||a._scope.localeCompare(b._scope));
 if(!rows.length)return '';
 const visible=rows.slice(0,10);
 const list=visible.map(item=>{const severity=riskSeverityParts(item.severity);return `<a class="risk-row" href="${esc(reportRecordLink(item._kind,item))}"><span class="risk-sev ${esc(severity.level)}">${esc(severity.level)}</span><span class="issue-heading"><span class="risk-title">${mdTitle(item.title||'Untitled finding')}${severity.note?`<small class="risk-qualifier">${esc(severity.note)}</small>`:''}</span>${priorReportBadge(item)}</span><span class="risk-scope">${esc(item._scope)}${item._recordNumber?' · '+esc(item._run_label||'record '+item._recordNumber):''}</span></a>`}).join('');
 const rejected=current.filter(item=>item.status==='rejected').length;
 return `<section class="risk-overview"><div class="row"><div><p class="flow-eyebrow">RISK REGISTER</p><h2>Vulnerabilities by risk</h2></div><a class="more" href="#bugs">All evidence →</a></div><p class="sub">Confirmed findings from other same-host assessments are labeled separately. Source leads and proposed verdicts remain unverified. ${rejected} rejected ${rejected===1?'lead':'leads'} excluded.</p><div class="risk-list">${list}</div>${rows.length>visible.length?`<p class="sub">Showing ${visible.length} of ${rows.length}; open Findings & hypotheses for the full registry.</p>`:''}</section>`;
}
