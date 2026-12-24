function referenceURL(value){
 try{
  const url=new URL(value);
  if(['https:','http:'].includes(url.protocol)&&!url.username&&!url.password)return url;
 }catch{}
 return null;
}
function referenceLink(value,title){
 const url=referenceURL(value);
 return url?`<a href="${esc(url.href)}" target="_blank" rel="noreferrer noopener">${esc(title)} ↗</a>`:esc(title);
}

// Recheck stored recommendations when opening reports from older producers.
function reviewAdvice(research,inventory){
 const normalize=name=>name.toLowerCase().replaceAll('_','-');
 const declared=new Set(inventory.filter(c=>typeof c.name==='string'&&c.name.trim()).map(c=>normalize(c.name)));
 const withheld=[...(research.rejected_recommendations||[])],checks=[];
 for(const item of research.recommendations||[]){
  const action=item.action||'';
  const change=/\b(upgrade|downgrade|bump|install|pin)\b|\b(update|move|switch)\b.*\b(v?\d+\.\d+|version|release)\b/i.test(action);
  if(change){
   const matches=(research.agent_references||[]).filter(ref=>ref.id!=null&&ref.id===item.reference);
   const name=matches.length===1?matches[0].package:null;
   const names=normalize(action).match(/[@a-z0-9][a-z0-9@./+-]*/g)||[];
   if(typeof name!=='string'||!declared.has(normalize(name))||!names.some(token=>token.replace(/\.$/,'')===normalize(name))){
    withheld.push({action,reason:'The cited package, suggested change and recorded inventory do not establish a match.'});
    continue;
   }
  }
  checks.push(item);
 }
 return {checks,withheld};
}

function adviceNotice(key){
 const count=advice.withheld.length;
 if(!count)return '';
 const label=count===1?'1 recommendation withheld':count+' recommendations withheld';
 if(key!=='plan')return `<p class="note">${label} due to missing package evidence. <a href="#plan">Review exclusions →</a></p>`;
 return panel(label,'<p>Check the dependency manifest before changing versions. The original agent summary may repeat excluded advice.</p>'+
  '<details><summary>Excluded advice and original summary</summary>'+advice.withheld.map(item=>
   '<p>'+esc(item.action)+'<small>'+esc(item.reason)+'</small></p>').join('')+'<p>'+esc(r.suggested_plan)+'</p></details>');
}

function contextPanel(ctx,title){
 if(!ctx)return '';
 const scores=p=>['relevant','authority','verification'].map(k=>k+' '+(p.scores?.[k]?.toFixed(2)??'—')).join(' · ');
 const rows=(ctx.pages||[]).map(p=>{
   const title=p.title||p.url||p.source_url||'Untitled page';
   const url=p.source_url||p.url;
   const label=p.reference?'['+p.reference+'] ':'';
   const version=p.package?[p.package,p.version].filter(Boolean).join(' '):'General reference';
   const details=p.passage?`<details class="passage"><summary>Read passage</summary><div class="prose">${esc(p.passage)}</div></details>`:'';
   return [
     `${referenceLink(url,label+title)}<small>${esc(version)} · Query ${savedCount(p.batch)}</small>${details}`,
     badge(p.accepted?'Included':(p.status||'unknown').replaceAll('_',' '),!p.accepted)+'<small>'+esc(scores(p))+'</small>',
     esc(p.local_cache?'Local cache':p.origin||'—')+'<small>'+esc(p.fetched_at?new Date(p.fetched_at).toLocaleString():'')+'</small>'
   ];
 });
 return panel(title,`<p class="sub">${savedCount(ctx.accepted)} included · ${savedCount(ctx.candidates??ctx.pages?.length)} reviewed · ${savedCount(ctx.requested)} fetched · ${savedCount(ctx.cache_hits)} reused locally · ${savedCount(ctx.limit)} page limit</p>`+
   (ctx.cache_write_failed?blank('The local cache could not be written.'):'')+
   '<br>'+table(['Reference','Page scores','Retrieved'],rows)+blank('Relevance and authority must both reach 0.50. Verification measures whether a page gives concrete examples or expected behavior.'));
}
function documentation(){
 const initial=contextPanel(r.context,'Context · documentation');
 const focused=(r.targeted_refreshes||[]).map((refresh,i)=>contextPanel(refresh.context,
  `Context · focused public write-ups ${i+1}`)).join('');
 return initial+focused;
}

function recommendations(){
 if(!advice.checks.length)return '';
 const cards=advice.checks.map((item,i)=>{
    const ref=r.agent_references?.find(v=>v.id===item.reference);
    const region=r.index?.matches?.find(v=>v.id===item.region&&(!ref||v.query===ref.batch));
    const source=ref?`<details class="passage"><summary>[${ref.id}] ${esc(ref.package?ref.package+' '+ref.version:ref.title)}</summary><div class="prose">${esc(ref.passage)}</div>${referenceLink(ref.url,'Open document')}</details>`:'<small>No supporting passage linked</small>';
    const location=region?`<small>Related region #${region.id} · ${esc(region.file)} · lines ${region.first}–${region.last}</small>`:'';
    return `<article class="recommendation"><strong>${i+1}. ${esc(item.action)}</strong>${location}<p>${esc(item.verification)}</p>${source}</article>`;
 });
 return panel('Suggested checks',cards.join('')+blank('Region links indicate similarity. Verify each suggestion against the source and documentation.'));
}
