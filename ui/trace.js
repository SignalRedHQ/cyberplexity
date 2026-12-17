
const calls=d.trace||[],bill=d.billing||{},rt=d.runtime||{};
const usd=(v,n=5)=>typeof v==='number'?'$'+v.toFixed(n):'—';
const secs=v=>typeof v==='number'?(v/1000).toFixed(2)+'s':'—';
const fmt=v=>Number(v||0).toLocaleString('en-US');
const serialize=v=>typeof v==='string'?v:JSON.stringify(v,null,2);
function runSummary(){
 if(!calls.length)return '';
 return `<a href="#run" class="runBanner"><span>${icon('run')} <b>Harness transcript</b> · ${calls.length} requests</span><span>${secs(rt.total_ms)} &nbsp; · &nbsp; ${usd(bill.known_usd)} ${bill.unpriced_requests?'partial':'estimated'} &nbsp; →</span></a>`
}
function impact(){
 const items=[['Estimated cost',usd(bill.known_usd),bill.unpriced_requests?bill.unpriced_requests+' unpriced calls':'USD per run'],['Elapsed',secs(rt.total_ms),secs(bill.network_ms)+' in API calls'],['Tokens',fmt(bill.tokens),'Input and output'],['Lines read',fmt(rt.lines_read),fmt(s.source_files_checked??s.rust_files_checked)+' files checked']];
 return `<div class="metrics costMetrics">${items.map(([k,v,label])=>`<a href="#cost"><span>${k}</span><strong>${v}</strong><small>${label}</small></a>`).join('')}</div>`;
}
function comparison(){
 if(!d.comparison)return '';
 return panel('What changed with Perplexity?',table(['Measure','Offline','Full review'],[
 ['Elapsed time',secs(d.comparison.offline_ms),secs(rt.total_ms)],
 ['API cost','$0',usd(bill.known_usd)],['Unique sources',0,refs.length],
 ['Policy matches',fmt(d.matches.length),fmt(d.matches.length)]
 ])+blank('The same local checks produced identical matches in both runs. The online run added references, planning and evidence estimates. No project tests were executed.'));
}
function costs(){
 const rows=calls.map((c,i)=>[`<a href="#run/${i}">${i+1}. ${esc(c.component)}</a><small>${esc(c.model||(c.component==='Context'?'Page retrieval':'Web search'))}</small>`,secs(c.elapsed_ms),usd(c.cost_usd,8)+`<small>${esc(c.basis)}</small>`]);
 return impact()+panel('Perplexity requests',table(['Component','Duration','USD'],rows)+blank(`${usd(bill.reported_usd,8)} from API usage + ${usd(bill.estimated_usd,8)} at list rates. Tool fees included in Agent usage are counted once. Rates checked ${bill.rates_checked}. Your invoice may differ.`)+`<p><a href="https://docs.perplexity.ai/docs/getting-started/pricing" target="_blank" rel="noreferrer">API pricing ↗</a> · <a href="https://docs.perplexity.ai/docs/orchestrator/models" target="_blank" rel="noreferrer">Model rates ↗</a></p>`)+comparison()+
 panel('Review workload',table(['Rule','Files','Matches'],['unwrap_or_expect_method','unsafe_block','dbg_macro'].map(rule=>{const matches=d.matches.filter(m=>m.rule===rule);return [esc(rule.replaceAll('_',' ')),new Set(matches.map(m=>m.file)).size,fmt(matches.length)]}))+blank('A policy match is a syntax observation. It does not prove a vulnerability.'))
}
let timer;
function transcript(start=0){
 $('#content').insertAdjacentHTML('beforeend',impact()+`<section class="panel"><div class="row"><h2>Recorded API calls</h2><button id="play">▶ Replay run</button></div><p class="sub">Replay the saved exchanges without sending new requests. Search replies show retained links. Embedding inputs and vectors are omitted.</p><div class="conversation"><div id="steps"></div><div id="exchange" aria-live="polite"></div></div></section>`);
 let index=0;
 function show(i){
   index=i;
   const c=calls[i], req=c.request;
   const question=req.input??req.messages?.[0]?.content??req.query??req;
   let response=c.response;
   if(c.component==='Search')response=c.response.sources.map(item=>item.title+'\n'+item.url).join('\n\n');
   if(typeof response==='string'&&response.startsWith('{')){try{response=JSON.parse(response)}catch{}}
   const message=(who,value,cls='')=>`<div class="bubble ${cls}"><b>${esc(who)}</b><pre>${esc(serialize(value??'No response'))}</pre></div>`;
   $('#steps').innerHTML=calls.map((x,j)=>`<button data-step="${j}" ${i===j?'aria-current="step"':''}><span>${j+1}</span><div>${esc(x.component)}<small>${secs(x.elapsed_ms)} · ${usd(x.cost_usd,6)}</small></div></button>`).join('');
   $('#exchange').innerHTML=`<div class="row"><h2>${esc(c.phase)}</h2>${badge('HTTP '+(c.status||'error'),c.status!==200)}</div><p class="sub">POST /${esc(c.path)} · ${esc(c.model||(c.component==='Context'?'Page retrieval':'Web search'))}</p>`+
    message('Harness',question,'prompt')+message('Perplexity · '+c.component,response)+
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
