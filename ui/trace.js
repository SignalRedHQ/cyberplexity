
const calls=d.trace||[],bill=d.billing||{},rt=d.runtime||{};
const usd=(v,n=5)=>typeof v==='number'?'$'+v.toFixed(n):'—';
const secs=v=>typeof v==='number'?(v/1000).toFixed(2)+'s':'—';
const fmt=v=>Number(v||0).toLocaleString('en-US');
const serialize=v=>typeof v==='string'?v:JSON.stringify(v,null,2);
// Read the persisted receipt formats in the same order as the billing summary.
// Zero is a real price; an absent or malformed price stays unknown.
function eventPrice(event){
 const usage=event.usage,cost=usage?.cost;
 return [cost?.total_cost,cost,usage?.total_cost,event.cost_usd].find(v=>Number.isFinite(v)&&v>=0);
}
function priceIsEstimate(event){
 return event.usage?.cost?.basis==='list_rate'||event.basis==='List rate';
}
function eventTotals(events){
 let known=0,estimated=0,missing=0;
 for(const event of events){
  const price=eventPrice(event);
  if(price===undefined){missing++;continue}
  known+=price;
  if(priceIsEstimate(event))estimated+=price;
 }
 return {known,estimated,missing};
}
function traceLabel(call){
 return call.model||call.path||call.phase||'';
}
function runSummary(){
 if(!calls.length)return '';
 return `<a href="#run" class="runBanner"><span>${icon('run')} <b>Harness transcript</b> · ${calls.length} ${calls.length===1?'request':'requests'}</span><span>${secs(rt.total_ms)} &nbsp; · &nbsp; ${usd(bill.known_usd)} ${bill.unpriced_requests?'partial':bill.estimated_usd?'includes estimates':''} &nbsp; →</span></a>`
}
function impact(){
 const recorded=value=>Number.isFinite(value)?fmt(value):'—';
 const checked=s.source_files_checked??s.rust_files_checked;
 const priceNote=bill.unpriced_requests?fmt(bill.unpriced_requests)+' unpriced '+(bill.unpriced_requests===1?'call':'calls'):
  bill.estimated_usd>0?'Includes list rates':Number.isFinite(bill.known_usd)?'USD per run':'Total unavailable';
 const items=[['Known spend',usd(bill.known_usd),priceNote],
  ['Elapsed',secs(rt.total_ms),Number.isFinite(bill.network_ms)?secs(bill.network_ms)+' in API calls':'API time unavailable'],
  ['Tokens',recorded(bill.tokens),'Input and output'],
  ['Lines read',recorded(rt.lines_read),recorded(checked)+' files checked']];
 return `<div class="metrics costMetrics">${items.map(([k,v,label])=>`<a href="#cost"><span>${k}</span><strong>${v}</strong><small>${label}</small></a>`).join('')}</div>`;
}
function comparison(){
 if(!d.comparison)return '';
 return panel('What changed with Perplexity?',table(['Measure','Offline','Full review'],[
 ['Elapsed time',secs(d.comparison.offline_ms),secs(rt.total_ms)],
 ['API cost','$0',usd(bill.known_usd)],['Unique sources',0,refs.length],
 ['Policy matches',Number.isInteger(d.comparison.offline_policy_matches)?fmt(d.comparison.offline_policy_matches):'—',fmt(d.matches.length)]
 ]));
}
function workloadRows(matches){
 const rules=new Map();
 for(const match of matches){
  const name=match.rule||'Unspecified';
  if(!rules.has(name))rules.set(name,{files:new Set(),count:0});
  const rule=rules.get(name);
  if(match.file)rule.files.add(match.file);
  rule.count++;
 }
 return [...rules].map(([name,rule])=>[esc(name.replaceAll('_',' ')),fmt(rule.files.size),fmt(rule.count)]);
}
function costs(){
 const rows=calls.map((c,i)=>{
  const amount=eventPrice(c),basis=amount===undefined?'Unpriced':priceIsEstimate(c)?'List rate':c.basis||'Recorded';
  return [`<a href="#run/${i}">${i+1}. ${esc(c.component||recordedComponent(c))}</a><small>${esc(traceLabel(c))}</small>`,secs(c.elapsed_ms),usd(amount,8)+`<small>${esc(basis)}</small>`];
 });
 const parts=[];
 if(Number.isFinite(bill.reported_usd))parts.push(usd(bill.reported_usd,8)+' from API usage');
 if(Number.isFinite(bill.estimated_usd))parts.push(usd(bill.estimated_usd,8)+' at list rates');
 if(bill.rates_checked)parts.push('Rates checked '+bill.rates_checked);
 const notes=parts.length?blank(parts.join(' · ')+'. Your invoice may differ.'):'';
 const activityNote=activity.auditEvents.length?'<p class="sub">The transcript lists saved exchanges only. <a href="#workflow">See activity by component</a> for additional recorded events.</p>':'';
 const requests=rows.length?table(['Component','Duration','USD'],rows):blank('No request transcript was saved.');
 const workload=d.matches.length?panel('Review workload',table(['Rule','Files','Matches'],workloadRows(d.matches))+blank('Counts reflect the saved policy observations.')):'';
 return impact()+panel('Perplexity requests',notes+activityNote+requests+
  `<p><a href="https://docs.perplexity.ai/docs/getting-started/pricing" target="_blank" rel="noreferrer">API pricing ↗</a> · <a href="https://docs.perplexity.ai/docs/orchestrator/models" target="_blank" rel="noreferrer">Model rates ↗</a></p>`)+comparison()+workload;
}
let timer;
function transcript(start=0){
 $('#content').insertAdjacentHTML('beforeend',impact()+`<section class="panel"><div class="row"><h2>Recorded API calls</h2><button id="play">▶ Replay run</button></div><p class="sub">Replay the saved exchanges without sending new requests. Search replies show retained links. Embedding inputs and vectors are omitted.</p><div class="conversation"><div id="steps"></div><div id="exchange" aria-live="polite"></div></div></section>`);
 let index=0;
 function show(i){
   index=i;
   const c=calls[i], req=c.request;
   const question=req?.input??req?.messages?.[0]?.content??req?.query??req??'Request not recorded';
   let response=c.response;
   if(c.component==='Search'&&Array.isArray(response?.sources))response=response.sources.map(item=>[item?.title,item?.url].filter(Boolean).join('\n')).join('\n\n')||'No sources returned';
   if(typeof response==='string'&&response.startsWith('{')){try{response=JSON.parse(response)}catch{}}
   const message=(who,value,cls='')=>`<div class="bubble ${cls}"><b>${esc(who)}</b><pre>${esc(serialize(value??'No response'))}</pre></div>`;
   $('#steps').innerHTML=calls.map((x,j)=>`<button data-step="${j}" ${i===j?'aria-current="step"':''}><span>${j+1}</span><div>${esc(x.component||recordedComponent(x))}<small>${secs(x.elapsed_ms)} · ${usd(eventPrice(x),6)}</small></div></button>`).join('');
   $('#exchange').innerHTML=`<div class="row"><h2>${esc(c.phase||c.component||recordedComponent(c))}</h2>${badge(c.status?'HTTP '+c.status:'Status unavailable',!(c.status>=200&&c.status<300))}</div><p class="sub">${esc([c.path?'POST /'+c.path:'',c.model].filter(Boolean).join(' · '))}</p>`+
    message('Harness',question,'prompt')+message('Perplexity · '+(c.component||recordedComponent(c)),response)+
    `<details><summary>Request, tools and usage</summary><pre>${esc(serialize({request:req,tools:c.tools,usage:c.usage,cost_usd:c.cost_usd,basis:c.basis}))}</pre></details><div class="row"><button id="back" ${i?'':'disabled'}>← Previous</button><small>${i+1} / ${calls.length}</small><button id="next" ${i===calls.length-1?'disabled':''}>Next →</button></div>`;
   $('#back').onclick=()=>select(i-1);$('#next').onclick=()=>select(i+1);
 }
 function stop(){clearInterval(timer);timer=null;$('#play').textContent='▶ Replay run'}
 function select(i){stop();show(i)}
 $('#steps').onclick=e=>{const b=e.target.closest('button');if(b)select(Number(b.dataset.step))};
 $('#play').onclick=()=>{
   if(timer){stop();return}
   show(0);$('#play').textContent='Ⅱ Pause';
   timer=setInterval(()=>{if(index+1>=calls.length){stop();return}show(index+1)},3500);
 };
 show(Number.isInteger(start)&&calls[start]?start:0);
}
