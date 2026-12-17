// Optional cloud evidence widgets inside the shared dashboard pages.
const aws=d.aws_audit;
const awsSeverity=level=>`<span class="aws-sev ${esc(level)}">${esc(level)}</span>`;
const awsMetricRows=()=>Object.entries(aws?.metrics||{}).flatMap(([scope,metrics])=>
 Object.entries(metrics||{}).filter(([,value])=>typeof value==='number'||typeof value==='boolean')
  .map(([name,value])=>[esc(scope),esc(name.replaceAll('_',' ')),esc(value)]));
function awsOverview(){
 const priority=(aws.priorities||[]).map((finding,index)=>`<a class="aws-priority" href="#bugs/${encodeURIComponent(finding.id)}"><span class="caps">Priority ${index+1} · ${esc(finding.id)}</span><h2>${esc(finding.title)}</h2><p>${esc(finding.next_action||'Review the finding details.')}</p></a>`).join('');
 const findings=aws.findings||[],total=findings.length;
 const counts=Object.fromEntries(['critical','high','medium'].map(level=>[level,findings.filter(item=>item.severity===level).length]));
 const criticalEnd=total?100*counts.critical/total:0,highEnd=total?100*(counts.critical+counts.high)/total:0;
 const donut=`<div class="aws-ring-row"><div class="aws-ring" style="--critical-end:${criticalEnd}%;--high-end:${highEnd}%" role="img" aria-label="${counts.critical} critical, ${counts.high} high, ${counts.medium} medium findings"><div class="aws-ring-inner"><b>${total}</b><small>findings</small></div></div><div class="aws-legend">${['critical','high','medium'].map(level=>`<div><i style="background:var(--${level})"></i>${esc(level)}<b>${counts[level]}</b></div>`).join('')}</div></div><p class="aws-chart-note">Severity is a review priority; each finding retains its own evidence and validation state.</p>`;
 const kpis=[[total,'findings'],[Object.keys(aws.accounts||{}).length,'scopes'],[(aws.trust_boundaries||[]).length,'trust boundaries'],[(aws.gaps||[]).length,'open gaps']]
  .map(([number,label])=>`<div class="aws-kpi"><b>${number}</b><span>${esc(label)}</span></div>`).join('');
 return perplexityOverview()+`<div class="aws-priorities">${priority}</div><div class="aws-kpis">${kpis}</div><div class="aws-charts">${panel('Priority distribution',donut)}${panel('Recorded measures',table(['Scope','Measure','Value'],awsMetricRows()))}</div>`+awsWidgets();
}
function awsWidgets(){
 return (aws?.widgets||[]).map(widget=>{
  if(widget.type==='metric')return panel(widget.title||'Metric',`<div class="aws-kpi"><b>${esc(widget.value)}</b><span>${esc(widget.description||'')}</span></div>`);
  if(widget.type==='bar'&&Array.isArray(widget.rows)){
   const rows=widget.rows.map(row=>{
    const total=Number(row.total)||0,value=Number(row.value)||0,percent=total?Math.max(0,Math.min(100,100*value/total)):0;
    return `<div class="aws-control"><div class="aws-control-title">${esc(row.label)}</div><div class="aws-control-row"><span>${esc(value)}</span><div class="aws-track"><i class="aws-fill" style="width:${percent}%"></i></div><b>${esc(total)}</b></div></div>`;
   }).join('');
   return panel(widget.title||'Coverage',rows);
  }
  if(widget.type==='table'&&Array.isArray(widget.columns)&&Array.isArray(widget.rows))return panel(widget.title||'Details',table(widget.columns,widget.rows.map(row=>row.map(esc))));
  return '';
 }).join('');
}
function awsFindingMarkup(finding,open=false){
 const resources=(finding.resources||[]).map(resource=>`<li class="aws-resource">${esc(resource)}</li>`).join('');
 return `<article class="aws-finding" id="${esc(finding.id)}"><div class="aws-finding-head"><div><div class="id">${esc(finding.id)} · ${esc(finding.environment||finding.scope||'scope not recorded')} · ${esc(String(finding.status||'unverified').replaceAll('_',' '))}</div><h2>${esc(finding.title)}</h2></div>${awsSeverity(finding.severity||'unknown')}</div><p><b>Observed:</b> ${esc(finding.observation||'No observation recorded.')}</p><p><b>Do next:</b> ${esc(finding.next_action||'Review this item.')}</p><p><b>Done when:</b> ${esc(finding.acceptance_test||'Validation criteria not recorded.')}</p><details ${open?'open':''}><summary>Resources, evidence and limits</summary><ul>${resources}</ul><p class="meta">Evidence: ${esc(finding.evidence_path||'not recorded')} · confidence ${esc(finding.confidence||'unknown')}</p><p class="meta">Limit: ${esc(finding.counterevidence_or_limit||'not recorded')}</p></details></article>`;
}
function awsFindings(selected){
 const rank={critical:0,high:1,medium:2,low:3};
 const sorted=[...(aws.findings||[])].sort((a,b)=>(rank[a.severity]??4)-(rank[b.severity]??4)||String(a.id).localeCompare(String(b.id)));
 $('#content').insertAdjacentHTML('beforeend',`<div class="aws-filter"><input type="search" placeholder="Search finding, resource or action" aria-label="Search findings"><select aria-label="Filter severity"><option value="">All severities</option>${[...new Set(sorted.map(item=>item.severity))].map(level=>`<option>${esc(level)}</option>`).join('')}</select></div><p class="sub" id="result-count"></p><section class="panel" id="finding-list"></section>`);
 const input=$('.aws-filter input'),select=$('.aws-filter select'),list=$('#finding-list'),counter=$('#result-count');
 function update(){
  const q=input.value.trim().toLowerCase(),level=select.value;
  const rows=sorted.filter(item=>(!level||item.severity===level)&&(!q||JSON.stringify(item).toLowerCase().includes(q)));
  list.innerHTML=rows.length?rows.map(item=>awsFindingMarkup(item,item.id===selected)).join(''):'<p class="empty">No findings match the filter.</p>';
  counter.textContent=`Showing ${rows.length} of ${sorted.length} findings`;
 }
 input.addEventListener('input',update);select.addEventListener('change',update);update();
 if(selected){const target=document.getElementById(selected);if(target)requestAnimationFrame(()=>target.scrollIntoView({block:'start'}));}
}
function awsBoundaries(){
 const rows=(aws.trust_boundaries||[]).map(edge=>[esc(edge.direction||''),esc(edge.path||''),esc(edge.decision||'')]);
 const architecture=aws.architecture||{};
 return panel('Service path',`<p>${esc(architecture.service_path||'Service path not recorded.')}</p><p class="sub">${esc(architecture.origin_note||'')}</p>`)+
  panel('Trust boundaries',table(['Direction','Observed path','Decision'],rows))+
  panel('Recorded measures',table(['Scope','Measure','Value'],awsMetricRows()));
}
function awsCoverage(){
 const gaps=(aws.gaps||[]).map(gap=>`<li>${esc(gap)}</li>`).join('');
 const sources=Object.entries(aws.evidence||{}).map(([name,path])=>[esc(name),esc(path)]);
 return panel('Evidence sources',table(['Source','Record'],sources))+
  panel('Open gaps',gaps?`<ul>${gaps}</ul>`:blank('No gaps recorded. This does not prove complete coverage.'));
}
function awsPage(key,step){
 if(key==='overview')return awsOverview();
 if(key==='workflow')return perplexityWorkflow();
 if(key==='security')return awsBoundaries();
 if(key==='evidence')return awsCoverage();
 if(key==='bugs'){awsFindings(step?decodeURIComponent(step):'');return '';}
 return '';
}
