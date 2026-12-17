function contextPanel(ctx,title){
 if(!ctx)return '';
 const scores=p=>['relevant','authority','verification'].map(k=>k+' '+(p.scores?.[k]?.toFixed(2)??'—')).join(' · ');
 const rows=ctx.pages.map(p=>{
   const title=p.title||p.url;
   const url=p.source_url||p.url;
   const label=p.reference?'['+p.reference+'] ':'';
   const version=p.package?p.package+' '+p.version:'General reference';
   const details=p.passage?`<details class="passage"><summary>Read passage</summary><div class="prose">${esc(p.passage)}</div></details>`:'';
   return [
     `<a href="${esc(url)}" target="_blank" rel="noreferrer noopener">${esc(label+title)} ↗</a><small>${esc(version)} · Query ${p.batch}</small>${details}`,
     badge(p.accepted?'Included':p.status.replaceAll('_',' '),!p.accepted)+'<small>'+esc(scores(p))+'</small>',
     esc(p.local_cache?'Local cache':p.origin||'—')+'<small>'+esc(p.fetched_at?new Date(p.fetched_at).toLocaleString():'')+'</small>'
   ];
 });
 return panel(title,`<p class="sub">${ctx.accepted} included · ${ctx.candidates??ctx.pages.length} reviewed · ${ctx.requested} fetched · ${ctx.cache_hits} reused locally · ${ctx.limit} page limit</p>`+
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
 if(!r.recommendations?.length)return '';
 const cards=r.recommendations.map((item,i)=>{
    const ref=r.agent_references.find(v=>v.id===item.reference);
    const region=r.index?.matches.find(v=>v.id===item.region&&(!ref||v.query===ref.batch));
    const source=ref?`<details class="passage"><summary>[${ref.id}] ${esc(ref.package?ref.package+' '+ref.version:ref.title)}</summary><div class="prose">${esc(ref.passage)}</div><a href="${esc(ref.url)}" target="_blank" rel="noreferrer noopener">Open document ↗</a></details>`:'<small>No supporting passage linked</small>';
    const location=region?`<small>Related region #${region.id} · ${esc(region.file)} · lines ${region.first}–${region.last}</small>`:'';
    return `<article class="recommendation"><strong>${i+1}. ${esc(item.action)}</strong>${location}<p>${esc(item.verification)}</p>${source}</article>`;
 });
 return panel('Suggested checks',cards.join('')+blank('Region links indicate similarity. Verify each suggestion against the source and documentation.'));
}
