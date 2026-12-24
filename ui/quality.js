function qualityLocation(loc){
 if(loc?.file)return [loc.file,loc.line,loc.column].filter(v=>v!=null).join(':');
 const name=[loc?.package,loc?.version].filter(Boolean).join(' ');
 return [loc?.ecosystem,name].filter(Boolean).join(' · ')||'Location unavailable';
}
function comparisonPanel(q){
 const c=q.comparison;
 if(!c)return '';
 const previous=Array.isArray(c.absent)?c.absent:[];
 const stats=new Map();
 for(const item of [...q.items,...previous]){
  const label=item.change||'Change unrecorded';
  stats.set(label,1+(stats.get(label)||0));
 }
 const counts=[...stats].map(([label,n])=>badge(n+' '+label.toLowerCase(),['New','Changed','Not rechecked','Policy changed','Possible move'].includes(label))).join(' ');
 const date=Date.parse(c.generated_at);
 const prior=Number.isFinite(date)?'Compared with '+new Date(date).toLocaleString():'Compared with the previous report';
 const warning=c.license_policy_changed?'<p class="note warn">The license allowlist changed. Review affected declarations again.</p>':'';
 const absent=previous.length?`<details id="priorItems">${disclosure('Previous items outside this queue',previous.length,'history')}
  <p class="sub">A missing item can reflect a change in scope or settings. Check the original evidence before closing it.</p>
  ${table(['Previous evidence','Last status','Change'],previous.map(i=>[
    esc(qualityLocation(i.location))+'<small>'+esc(i.tool)+' · '+esc(i.rule)+'</small>'+esc(i.message),
    esc(reviewState(i)),esc(i.change)
  ]))}</details>`:'';
 const missing=Array.isArray(c.absent)?'':blank('The earlier item list was not recorded.');
 return panel('Since the previous run',`<p class="sub">${esc(prior)}</p><div class="changeCounts">${counts||(!missing?'No items in either report':'')}</div>${missing}${warning}${absent}`);
}
function scoreDetails(item){
 const facts=item.signals;
 if(!facts)return '';
 if(!item.question)return '<small>Outside request budget</small>';
 const details=[];
 if(facts.language)details.push(facts.language);
 if(facts.limit)details.push('Observed '+facts.observed+' · limit '+facts.limit);
 if(facts.manifests!=null)details.push(facts.manifests+' manifest(s) · '+(facts.version_known?'version recorded':'version unknown'));
 if(facts.comparison)details.push(facts.comparison);
 const step=(d.trace||[]).findIndex(t=>t.request?.questions?.[item.question]);
 return `<details><summary>Score inputs</summary><small>${esc([facts.rule,...details].join(' · '))}</small>`+
   (step>=0?`<a href="#run/${step}">${esc(item.question)} ↗</a>`:'')+'</details>';
}
function previousEvidence(item){
 if(!item.change)return '';
 const prev=item.previous;
 const lines=[];
 if(prev?.location)lines.push('Previously at '+qualityLocation(prev.location));
 if(item.change==='Changed'&&prev?.message!==item.message)lines.push('Earlier evidence · '+prev.message);
 if(prev?.status&&item.change!=='Recurring')lines.push('Previous status · '+prev.status);
 if(typeof prev?.probability==='number')lines.push('Previous score · '+prev.probability.toFixed(3));
 return `<small>${esc([item.change,...lines].join(' · '))}</small>`;
}
const unsavedNotice='Unsaved changes. Export JSON before closing the page.';
let reviewEdited=false;
let reviewRevision=0;
function warnOnExit(event){
 event.preventDefault();
 event.returnValue=true;
}
function setReviewEdited(value){
 if(value)reviewRevision++;
 reviewEdited=value;
 if(value){
  window.addEventListener('beforeunload',warnOnExit);
  if($('#changes'))$('#changes').textContent=unsavedNotice;
 }
 else window.removeEventListener('beforeunload',warnOnExit);
}
function reviewState(item) {
 return item.actions?.at(-1)?.status || item.status || 'Open';
}
function qualitySummary() {
 const q=d.quality;
 if(!q)return '';
 const open=q.items.filter(i=>['Open','In progress'].includes(reviewState(i)));
 return panel('Quality & licenses',`<p>${open.length} active · ${open.filter(i=>i.priority==='First').length} prioritized first · ${savedCount(q.duplicates)} duplicates merged</p><small>${esc(q.sources?.join(' · ')||'Sources not recorded')} · Advisory queue, separate from the local verdict</small>`,'quality');
}
function showQuality(){
 function qualityHistory(item){
  if(!item.actions?.length)return '';
  const history=item.actions.map(a=>`<small>${esc(a.at)} · ${esc(a.status)}</small>`).join('');
  return `<details><summary>Review history (${item.actions.length})</summary>${history}</details>`;
 }
 const q=d.quality, packages=q.sbom?.components||[];
 const get=(pkg,name)=>pkg.properties?.find(p=>p.name==='cyberplexity:'+name)?.value;
 const licenses=pkg=>(pkg.licenses||[]).map(l=>l.license?.name||l.license?.id||l.expression)
  .filter(Boolean).join(' / ')||'No declaration';
 const coverage=q.coverage;
 const scored=coverage ? `${savedCount(coverage.scored)} of ${q.items.length} scored · ${savedCount(coverage.questions)} questions · ${savedCount(coverage.over_budget)} outside budget` : 'Local review · no remote scores';
 const count=priority=>q.items.filter(i=>i.priority===priority).length;
 const metrics=[['First',count('First'),'Score ≥ 0.75'],['Review',count('Review'),'Includes unscored items'],['Later',count('Later'),'Score < 0.35'],['Components',packages.length,q.sbom?'In bill of materials':'No bill supplied']];
 $('#content').insertAdjacentHTML('beforeend',`<div class="metrics">${metrics.map(([label,value,hint],i)=>`<a href="#quality" data-bucket="${i}"><span>${esc(label)}</span><strong>${value}</strong><small>${esc(hint)}</small></a>`).join('')}</div>`+
 comparisonPanel(q)+panel('Review activity',`<p id="activity" aria-live="polite"></p><small>${savedCount(q.duplicates)} duplicates merged · ${savedCount(q.ignored)} unsupported diagnostics skipped · ${esc(scored)}</small><p class="sub" id="changes">${reviewEdited?unsavedNotice:'Use Export JSON to save review actions for the next run.'}</p>`));
 const update=()=>{
   $('#activity').textContent=['Open','In progress','Deferred','Reviewed'].map(s=>q.items.filter(i=>reviewState(i)===s).length+' '+s.toLowerCase()).join(' · ');
 };
 update();
 const rows=q.items.map((item,index)=>{
   const loc=item.location||{};
   const target=qualityLocation(loc);
   return {index,target,change:item.change,detail:loc.file||!item.location?'':licenses(loc),rule:item.rule,tool:item.tool,priority:item.priority,message:item.message,status:reviewState(item)};
 });
 const draw=entries=>table(['Evidence','Priority','Status'],entries.map(row=>{
    const item=q.items[row.index],loc=item.location||{};
    const manifests=loc.properties?.filter(p=>p.name==='cyberplexity:manifest').map(p=>p.value).join(', ');
    return [
       `<strong>${esc(row.target)}</strong><small>${esc(row.tool)} · ${esc(row.rule)}${item.occurrences>1?' × '+item.occurrences:''}</small><div>${esc(item.message)}</div>`+
       (row.detail?`<small>${esc(row.detail)} · ${esc(manifests)}</small>`:'')+
       previousEvidence(item)+`<div class="review-history">${qualityHistory(item)}</div>`,
       badge(item.priority,item.priority==='First')+'<small>'+(item.probability?.toFixed(3)??'Unscored')+'</small>'+scoreDetails(item),
       `<select data-item="${row.index}" aria-label="Review status for ${esc(row.target)}">${['Open','In progress','Deferred','Reviewed'].map(s=>`<option ${s===row.status?'selected':''}>${s}</option>`).join('')}</select>`
    ];
 }));
 const filter=(label,options)=>{
    const select=document.createElement('select');
    select.setAttribute('aria-label','Filter '+label);
    select.add(new Option('All '+(label==='priority'?'priorities':label==='status'?'statuses':'changes'),''));
    for(const name of options)select.add(new Option(name,name));
    select.onchange=()=>$('.filters input').oninput();
    return select;
 };
 const priority=filter('priority',metrics.slice(0,3).map(([name])=>name));
 const status=filter('status',['Open','In progress','Deferred','Reviewed']);
 const change=filter('change',[...new Set(rows.map(row=>row.change).filter(Boolean))]);
 const refreshRows=list('Review queue',rows,row=>row.tool,draw,null,row=>
   (!priority.value||priority.value===row.priority)&&(!status.value||status.value===row.status)&&(!change.value||change.value===row.change));
 $('.filters').append(priority,status);
 if(q.comparison)$('.filters').append(change);
 function changeStatus(event){
    const control=event.target.closest('select[data-item]');
    if(!control)return;
    const row=rows[Number(control.dataset.item)];
    if(!row||row.status===control.value)return;
    const fromReader=reader.contains(control);
    const position=[...document.querySelectorAll('#list select[data-item]')].findIndex(el=>el.dataset.item===control.dataset.item);
    row.status=control.value;
    (q.items[row.index].actions??=[]).push({status:row.status,at:new Date().toISOString()});
    setReviewEdited(true);
    update();
    refreshRows();
    // A status filter may have moved this entry out of the visible list.
    const restoreFocus=()=>{
     const controls=document.querySelectorAll('#list select[data-item]');
     const same=$('#list select[data-item="'+row.index+'"]');
     const next=same||controls[position]||controls[controls.length-1];
     const target=fromReader?next?.closest('tr')?.querySelector('.inspect'):next;
     (target||$('.filters input')).focus({preventScroll:true});
    };
    if(!fromReader){restoreFocus();return}
    const history=reader.querySelector('.review-history');
    if(history){
     history.innerHTML=qualityHistory(q.items[row.index]);
     history.querySelector('details').open=true;
    }
    let notice=reader.querySelector('.review-notice');
    if(!notice){
     notice=document.createElement('small');
     notice.className='review-notice';
     notice.setAttribute('role','status');
     control.after(notice);
    }
    notice.textContent=$('#changes').textContent;
    reader.onclose=()=>{reader.onclose=null;restoreFocus()};
 }
 $('#list').addEventListener('change',changeStatus);
 reader.onchange=changeStatus;
 if(q.sbom){
   const stats=new Map();
   for(const p of packages){
      const key=get(p,'license-status')||'Unrecorded';
      stats.set(key,(stats.get(key)||0)+1);
   }
   const policy=q.allowed?.length?'Exact declarations on the allowlist · '+q.allowed.join(' · '):'No allowlist supplied. Declarations are recorded without approval.';
   $('#content').insertAdjacentHTML('beforeend',panel('Bill of materials',`<div id="licenseSummary" class="row"><p>${esc([...stats].map(([k,v])=>v+' '+k).join(' · '))}</p><button id="downloadBill">Export CycloneDX ↓</button></div><p class="sub">${esc(policy)}</p><details>${disclosure('Components',packages.length,'inventory')}${table(['Component','Declaration','Status'],packages.map(p=>[esc(p.name)+'<small>'+esc(get(p,'ecosystem'))+' · '+esc(p.version||get(p,'requirement')||'Unresolved')+'</small>',esc(licenses(p)),esc(get(p,'license-status')||'Unrecorded')]))}</details>`));
   $('#downloadBill').onclick=()=>downloadJson(q.sbom,'bom.cdx.json');
 }
 document.querySelectorAll('[data-bucket]').forEach(link=>link.onclick=event=>{
    event.preventDefault();
    const i=Number(link.dataset.bucket);
    if(i===3){$('#licenseSummary')?.scrollIntoView();return}
    $('.filters select').value='';status.value='';change.value='';
    const input=$('.filters input');
    input.value='';priority.value=metrics[i][0];input.oninput();input.focus();
 });
}
