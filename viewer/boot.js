'use strict';
(async()=>{
 const picker=document.getElementById('report-picker');
 const content=document.getElementById('content');
 const params=new URLSearchParams(location.search);
 const requested=params.get('report');
 const fail=message=>{
  document.getElementById('save').hidden=document.getElementById('theme').hidden=true;
  document.getElementById('project').textContent='Report library';
  document.getElementById('section').textContent='Unavailable';
  document.getElementById('scope').textContent='';
  document.querySelector('nav').replaceChildren();
  document.title='Report unavailable · Cyberplexity';
  const box=document.createElement('div'),heading=document.createElement('h1'),detail=document.createElement('p');
  box.className='hero';
  heading.textContent='Report unavailable';
  detail.textContent=message;
  box.append(heading,detail);
  content.replaceChildren(box);
 };
 try{
  const catalogResponse=await fetch('/api/reports',{cache:'no-store'});
  if(!catalogResponse.ok)throw new Error('Could not load the report list.');
  const catalog=await catalogResponse.json();
  const rows=Array.isArray(catalog.reports)?catalog.reports:[];
  if(catalog.oversized?.length){
   const notice=document.createElement('details'),heading=document.createElement('summary');
   const count=catalog.oversized.length;
   heading.textContent=`${count} ${count===1?'file exceeds':'files exceed'} the ${catalog.size_limit_bytes/1048576} MiB viewer limit`;
   const instructions=document.createElement('p');
   instructions.textContent='Restart the viewer with a larger --max-report-mib value to open these files.';
   notice.className='panel';notice.append(heading,instructions);
   for(const path of catalog.oversized){
    const line=document.createElement('p');line.textContent=path;notice.append(line);
   }
   content.before(notice);
  }
  runView(catalog,params);
  if(projectView(catalog,params,picker,content))return;
  const project=params.get('project');
  const choice=requested===null&&project===null?await defaultReport(rows):
   {row:rows.find(row=>row.path===requested&&(project===null||row.project===project))};
  const selected=choice.row;
  if(!selected){
   const available=picker.options.length>0;
   const missing=new Option(available?'Choose a report or project':'No reports available','',true,true);
   missing.disabled=true;
   picker.prepend(missing);
   picker.value='';
   if(catalog.oversized?.includes(requested))throw new Error(sizeNotice(catalog.size_limit_bytes));
   const subject=requested===null?'project':'report';
   throw new Error(`The requested ${subject} is unavailable. `+
    (available?'Choose another entry above.':'Check the link or refresh the library.'));
  }
  picker.value=picker.dataset.current=selected.path;
  if(selected.watch)await monitor(selected.path,choice.progress);
  const {response,body,missing}=choice.snapshot??await readSnapshot(selected.path);
  if(response.status===413)throw new Error(sizeNotice(catalog.size_limit_bytes));
  if(missing&&selected.watch){
   const box=document.createElement('div'),heading=document.createElement('h1'),detail=document.createElement('p');
   box.className='hero';heading.textContent='No report yet';
   detail.textContent='The first checkpoint appears here once the run writes it. If the run has ended, the log above says why.';
   box.append(heading,detail);content.replaceChildren(box);
   document.getElementById('live-logbox').open=true;
   document.getElementById('save').hidden=document.getElementById('theme').hidden=true;
   document.getElementById('project').textContent=selected.project;
   document.getElementById('section').textContent=selected.label;
   return;
  }
  if(!response.ok||missing)throw new Error('The selected JSON report could not be loaded.');
  try{checkReport(JSON.parse(body))}catch(error){
   if(error instanceof SyntaxError)throw new Error('The selected JSON report is not valid JSON.');
   throw error;
  }
  await loadRenderer();
  renderReport(body);
 }catch(error){fail(error.message||String(error));}
})();

async function readSnapshot(key){
 const response=await fetch('/reports/'+key.split('/').map(encodeURIComponent).join('/'),{cache:'no-store'});
 const body=response.ok?await response.text():'';
 return {response,body,missing:response.status===404||(response.ok&&!body.trim())};
}

async function readProgress(key){
 const response=await fetch('/api/progress?report='+encodeURIComponent(key),{cache:'no-store'});
 if(!response.ok)throw new Error('Progress is unavailable.');
 return response.json();
}

// The library lists monitors first. Only the unqualified home page may skip
// one, and only if it has no readable file and is no longer reporting activity.
async function defaultReport(rows){
 for(const [index,row] of rows.entries()){
  if(!row.watch||index===rows.length-1)return {row};
  const progress=await readProgress(row.path).catch(()=>null);
  if(!['unknown','stopped','output ready'].includes(progress?.status))return {row,progress};
  const snapshot=await readSnapshot(row.path);
  if(!snapshot.missing)return {row,progress,snapshot};
 }
 return {};
}

function checkReport(report){
 if(report?.schema_version!==8)throw new Error('Unsupported report schema. Expected a Cyberplexity schema 8 report.');
 if(!report.summary?.tests||!report.research||!Array.isArray(report.inventory?.manifests)
    ||![report.matches,report.unreadable,report.imported_results].every(Array.isArray)
    ||report.inventory.manifests.some(m=>!Array.isArray(m?.components))){
  throw new Error('This report is incomplete. Select another report or restore the original JSON.');
 }
}

// Fetch the renderer once. A checkpoint can then be applied synchronously after
// checking that the same report is still visible and no new edits were made.
let renderer;
function loadRenderer(){
 if(!renderer)renderer=new Promise((resolve,reject)=>{
  const script=document.createElement('script');
  const failed=message=>{
   renderer=null;
   script.remove();
   reject(new Error(message));
  };
  script.src='/assets/app.js';
  script.onload=()=>typeof window.renderCyberplexityReport==='function'?resolve():
   failed('The report renderer did not start. Reload the page. If this persists, restart the local viewer.');
  script.onerror=()=>failed('Could not load the report renderer. Check that the local viewer is running and reload the page.');
  document.body.append(script);
 });
 return renderer;
}

function renderReport(text){
 const data=document.getElementById('data');
 const app=window.cyberplexityApp;
 const view=app?.view()||[],edited=app?.edited();
 const clear=()=>{
  window.cyberplexityApp?.teardown();
  window.cyberplexityApp=null;
  data.textContent='';
 };
 const draw=(text,dirty=false)=>{
  clear();
  data.textContent=text;
  window.renderCyberplexityReport();
  window.cyberplexityApp.restore(view,dirty);
 };
 try{
  // Pass the exact file text through. A parse/stringify round trip here
  // would round large numeric identifiers before the renderer sees them.
  draw(text);
 }catch{
  // The embedded JSON predates any edits. Serialize the old in-memory copy
  // only on failure so a normal refresh doesn't duplicate a large report.
  if(app)draw(app.snapshot(),edited);
  else clear();
  throw new Error('Unable to display this report. Check that the JSON contains a complete snapshot.');
 }
}

async function refreshReport(key,force=false,cancelled=()=>false){
 const app=window.cyberplexityApp,revision=app?.revision(),hash=location.hash;
 const blocked=()=>cancelled()||window.cyberplexityApp!==app||location.hash!==hash||
  app?.revision()!==revision||document.querySelector('dialog[open]')||
  (!force&&(document.hidden||app?.edited()||app?.playing()||
   document.activeElement?.matches('input,select,textarea')||
   document.querySelector('#content details[open]')||window.getSelection()?.toString()));
 if(blocked())return false;
 const {response,body}=await readSnapshot(key);
 if(response.status===413)throw new Error('The new file exceeds the viewer size limit. Restart with a larger --max-report-mib value.');
 if(!response.ok)throw new Error('The new snapshot is not ready yet.');
 checkReport(JSON.parse(body));
 await loadRenderer();
 if(blocked())return false;
 if(app?.edited()&&!confirm('Loading the newer report discards unsaved review edits. Continue?'))return false;
 const x=window.scrollX,y=window.scrollY;
 try{renderReport(body)}finally{window.scrollTo(x,y)}
 document.getElementById('save').hidden=document.getElementById('theme').hidden=false;
 return true;
}

function sizeNotice(bytes){
 return `File over ${bytes/1048576} MiB. Restart the viewer with a larger --max-report-mib value.`;
}

function liveSpendText(p){
 const known=Number.isFinite(p.known_usd)?p.known_usd:p.reported_usd;
 if(!Number.isFinite(known))return 'Spend unavailable';
 const usd=new Intl.NumberFormat('en-US',{style:'currency',currency:'USD'});
 const parts=['Known spend',usd.format(known)];
 if(p.estimated_usd>0)parts.push(usd.format(p.estimated_usd)+' estimated');
 if(p.unpriced_requests)parts.push(p.unpriced_requests+' unpriced '+(p.unpriced_requests===1?'call':'calls'));
 return parts.join(' · ');
}

function lastActivity(p){
 const name=String(p.last_stage||'').trim();
 if(!name)return '';
 const endpoint=String(p.last_endpoint||'').toLowerCase().split('/').pop();
 const labels=new Map([['decisions','Decisions'],['embeddings','Embeddings'],['search','Search'],
  ['context','Context'],['forge','Project tracker'],['local','Local'],['responses','Agent'],['agent','Agent']]);
 const tool=labels.get(endpoint);
 const stage=tool&&tool.toLowerCase()!==name.toLowerCase()?tool+' / '+name:name;
 return 'Last active · '+stage+(p.last_model?' · '+p.last_model:'')+' · ';
}

function progressLabels(p){
 const active=p.status==='running',ready=p.status==='output ready',stopped=p.status==='stopped';
 const terminal=ready||stopped;
 const status=active?'Live · Intermediate report':ready?'Final output available':stopped?
  (p.snapshot?'Stopped · Partial report':'Ended without a report · See the run log'):'Status unavailable';
 const wave=p.wave?'Wave '+p.wave:ready?'Output saved':stopped?'Run ended':active?'Preparing report':'Awaiting status';
 const plural=(n,label)=>n+' '+label+(n===1?'':label==='pass'?'es':'s');
 const left=Math.max(0,p.total-p.done);
 let count=p.total?p.done+' / '+p.total+' passes recorded'+(left?' · '+left+(terminal?' unrecorded':' pending'):''):
  p.done?plural(p.done,'pass')+' recorded · Total unavailable':terminal?'No wave totals recorded':'Waiting for a wave total';
 if(p.failed)count+=' · '+p.failed+' failed';
 if(p.size_limit_bytes)count='Progress data incomplete';
 const events=p.size_limit_bytes?sizeNotice(p.size_limit_bytes):
  terminal&&!p.wave&&!p.events&&!p.passes&&!p.errors?'':plural(p.passes,'pass')+' overall · '+plural(p.events,'event')+' · '+plural(p.errors,'error');
 const activity=p.stale?'Last readable counters':terminal?'Last update':'Updated';
 const saved=lastActivity(p)+activity+' '+new Date(p.updated*1000).toLocaleTimeString();
 return {status,wave,count,events,saved,hideBar:Boolean(p.size_limit_bytes||(!p.total&&terminal))};
}

async function monitor(key,firstProgress){
 const el=name=>document.getElementById('live-'+name);
 const monitorPanel=document.getElementById('monitor');
 monitorPanel.hidden=false;
 let initial,latest,paused=false,pending=false,loading=false,stamp=0,elapsed=0,running=false;
 const refresh=async force=>{
  if(loading)return;
  loading=true;
  const target=latest;
  el('refresh').disabled=true;
  try{
   if(await refreshReport(key,force,()=>!force&&paused)){
    initial=target;
    el('refresh').textContent='Refresh report';
    el('refresh').classList.remove('new');
    el('note').hidden=true;
   }
  }catch(error){
   el('note').textContent=error instanceof SyntaxError?'Waiting for a complete snapshot.':error.message;
   el('note').hidden=false;
  }finally{
   el('refresh').disabled=false;
   loading=false;
  }
 };
 const clock=()=>{
  const seconds=elapsed+(running?Math.floor((Date.now()-stamp)/1000):0);
  el('time').textContent=[Math.floor(seconds/3600),Math.floor(seconds/60)%60,seconds%60].map(v=>String(v).padStart(2,'0')).join(':');
 };
 async function update(prefetched){
  if(paused||pending)return;
  pending=true;
  try{
   const p=prefetched??await readProgress(key);
   if(paused)return;
   stamp=Date.now();elapsed=p.elapsed;running=p.status==='running';clock();
   const labels=progressLabels(p);
   monitorPanel.dataset.status=p.status;
   for(const field of ['status','wave','count','events','saved'])el(field).textContent=labels[field];
   el('status').classList.toggle('running',running);
   const bar=el('bar');
   bar.hidden=labels.hideBar;
   if(p.total){bar.max=p.total;bar.value=p.done}else bar.removeAttribute('value');
   el('tools').textContent=p.tools.length?'Running · '+p.tools.join(' + '):running?'No active worker observed':'';
   el('spend').textContent=liveSpendText(p);
   el('stop').hidden=!p.stoppable;
   el('logbox').hidden=!p.log&&!p.command;
   el('command').textContent=p.command?p.command.join(' '):'';
   if(el('log').textContent!==p.log)el('log').textContent=p.log||'';
   // A process may finish without rewriting its last snapshot.
   latest=p.snapshot?String(p.snapshot)+'/'+p.status:null;
   if(initial===undefined)initial=latest;
   else if(latest&&(initial!==latest||!window.cyberplexityApp)){
    el('refresh').textContent='Load newer report';
    el('refresh').classList.add('new');
    await refresh(false);
   }
  }catch{
   running=false;
   el('status').textContent='Updates unavailable · Retrying';
   el('status').classList.remove('running');
   el('tools').textContent='Activity unavailable';
  }finally{pending=false}
 }
 el('refresh').onclick=()=>refresh(true);
 el('stop').onclick=async()=>{
  const button=el('stop');
  if(!button.dataset.armed){button.dataset.armed='1';button.textContent='Confirm stop';setTimeout(()=>{delete button.dataset.armed;button.textContent='Stop run'},4000);return}
  button.disabled=true;
  try{await fetch('/api/runs/stop',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({report:key})})}
  finally{button.disabled=false;delete button.dataset.armed;button.textContent='Stop run';update()}
 };
 el('pause').onclick=()=>{
  paused=!paused;
  el('pause').textContent=paused?'Resume updates':'Pause updates';
  if(paused){
   el('status').textContent='Viewer updates paused';
   el('status').classList.remove('running');
   el('tools').textContent='Last known activity';
   running=false;
  }else update();
 };
 await update(firstProgress);
 setInterval(update,5000);
 setInterval(clock,1000);
}
