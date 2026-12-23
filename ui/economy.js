// Read historical schema 8 reports only. Never recalculate saved amounts here.
function economyPanel(detail=false){
 const report=d.game_economy;
 if(!report)return '';
 const c=report.coverage||{};
 if(!Array.isArray(report.games))return '';
 const requested=report.games.filter(row=>row.requested);
 const ready=requested.filter(row=>row.ev!=null).length;
 const sourceCount=report.games.filter(row=>row.source_scenarios?.status==='source_scenarios').length;
 const publicEvidence=report.public_evidence;
 const publicOnly=!report.games.length&&Boolean(publicEvidence?.games?.length);
 const warning=publicOnly?'Public rules alone do not establish realized returns.':
  sourceCount?'Saved models cover base payouts only. Deployment settings and actual returns remain unverified.':
  c.calculated?'Saved calculations use the assumptions in the original report. Actual returns remain unverified.':
  'The original report did not establish expected returns.';
 const requestedCount=requested.length&&requested.length!==c.listed?
  `<p>${fmt(ready)} of ${fmt(requested.length)} requested games calculated</p>`:'';
 const summary=(warning?`<p class="note warn">${warning}</p>`:'')+
  (publicOnly?`<p>${fmt(publicEvidence.games.length)} public games assessed</p>`:
   `<p>${fmt(c.calculated||0)} of ${fmt(c.listed||0)} games calculated · ${fmt(sourceCount)} source payout models · ${fmt(c.missing||0)} gaps</p>`)+
  requestedCount;
 if(!detail)return panel('Game economics (legacy)',summary,'economy');
 const amount=n=>Number(n).toLocaleString('en-US',{maximumSignificantDigits:9});
 const games=report.games.map(row=>{
  const label=esc(row.name)+'<small>'+[row.requested?'Requested':'',row.candidate_source_files?fmt(row.candidate_source_files)+' candidate files':'',...(row.tables||[]).map(esc)].filter(Boolean).join(' · ')+'</small>';
  const ev=row.ev;
  if(!ev){
   const source=row.source_scenarios;
   if(source?.variants?.length){
    const pct=n=>(100*n).toFixed(4)+'%';
    const best=source.variants.reduce((a,b)=>b.gross_return_ratio>a.gross_return_ratio?b:a);
    const dimensions=best.configuration?[best.configuration,best.risk,best.picks+' picks']:
     best.rows?[best.risk,best.rows+' rows']:
     best.mode?[best.mode]:[best.target_multiplier+'× target'];
    const evidence=source.evidence.map(path=>`<code>${esc(path)}</code>`).join(', ');
    return [label,`<strong>${pct(source.minimum_gross_return_ratio)}–${pct(source.maximum_gross_return_ratio)} gross return</strong><small>${fmt(source.variants.length)} source scenarios · ${fmt(source.positive_ev_variants)} above 100%</small>`,
     `Best listed variant: ${esc(dimensions.join(' · '))}<small>${esc(source.model)}. ${esc(source.limitations)}</small><details><summary>Source evidence</summary>${evidence}</details>`];
   }
   if(row.source_gap){
    const gap=row.source_gap;
    return [label,badge('Source gap',true),`${esc(gap.reason)}<small>Needed: ${esc(gap.needed)}</small><details><summary>Source evidence</summary>${gap.evidence.map(path=>`<code>${esc(path)}</code>`).join(', ')}</details>`];
   }
   return [label,badge('Unknown',true),esc(row.reason)];
  }
  const ratio=ev.return_ratio==null?'Free play':amount(100*ev.return_ratio)+'% gross return';
  return [label,`<strong>${amount(ev.expected_net)} ${esc(ev.unit)}</strong><small>${ratio}</small>`,`${amount(ev.expected_gross)} gross − ${amount(ev.cost)} cost<small>${fmt(ev.outcomes)} outcomes · ${esc(ev.basis)}</small>`];
 });
 const errors=(report.errors||[]).map(e=>`<p class="note warn">${esc(e.file)} ${esc(e.reason)}</p>`).join('');
 let out=games.length?panel('Base payout scenarios and EV gaps',summary+errors+
  `<div class="economy-table">${table(['Game','Result','Model and limits'],games)}</div>`+(c.calculated?blank(report.scope):'')):panel('Game economics (legacy)',summary+errors);
 if(report.agent_review){
  const review=report.agent_review;
  out+=panel('Strategy review',`<p>${esc(review.summary||'')}</p>`+
   table(['Question','Basis','Validation'],(review.checks||[]).map(check=>[esc(check.question),esc((check.evidence_ids||[]).join(', ')),esc(check.validation_step)]))+
   (review.gaps||[]).map(gap=>`<p class="note">${esc(gap)}</p>`).join(''));
 }
 if(publicEvidence?.games?.length){
  const conditional=publicEvidence.games.filter(game=>game.status==='conditional_source_model').length;
  const publicRows=publicEvidence.games.map(game=>{
   const refs=(game.evidence||game.primary_evidence||[]).map(ref=>/^https:\/\//.test(ref.url)?
    `<a href="${esc(ref.url)}" target="_blank" rel="noopener noreferrer">${esc(ref.detail||ref.url)} ↗</a>`:esc(ref.detail||'')).join('<br>');
   return [esc(game.game),badge(String(game.status||'unknown').replaceAll('_',' '),game.status!=='conditional_source_model'),
    `${game.base_ev?esc(game.base_ev):''}<small>${(game.missing||[]).map(esc).join('; ')}</small><details><summary>Public evidence</summary>${refs}</details>`];
  });
  out+=panel('Public game evidence',`<p>${fmt(conditional)} of ${fmt(publicEvidence.games.length)} games have conditional public base models. ${esc(publicEvidence.scope||'')}</p>`+
   `<div class="economy-table">${table(['Game','Evidence state','Base EV model and missing inputs'],publicRows)}</div>`+
   blank(`Cross-game inputs: ${(publicEvidence.cross_game_gaps||[]).join('; ')}`));
 }
 const comparison=report.comparison;
 if(!comparison)return out;
 const rows=comparison.products.map(p=>{
   const ref=p.reference;
   const link=ref&&/^https:\/\//.test(ref.url)?`<a href="${esc(ref.url)}" target="_blank" rel="noopener noreferrer">${esc(ref.title||p.product)} ↗</a><details><summary>Passage</summary><p>${esc(ref.passage)}</p></details>`:badge(p.status.replaceAll('_',' '),true);
   const source=/^https:\/\//.test(p.source_url)?`<small><a href="${esc(p.source_url)}" target="_blank" rel="noopener noreferrer">Check original ↗</a></small>`:'';
   return [esc(p.question),esc(p.product),link+source];
 });
 return out+panel('Product comparisons',table(['Question','Product','Evidence'],rows)+blank(comparison.scope));
}
