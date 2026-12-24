'use strict';
(async()=>{
 const picker=document.getElementById('report-picker');
 const content=document.getElementById('content');
 const params=new URLSearchParams(location.search);
 const requested=params.get('report');
 const fail=message=>{content.innerHTML='';const box=document.createElement('div');box.className='hero';const heading=document.createElement('h1');heading.textContent='Report unavailable';const detail=document.createElement('p');detail.textContent=message;box.append(heading,detail);content.append(box);};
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
  const byProject=new Map();
  for(const row of rows){
   if(!byProject.has(row.project))byProject.set(row.project,[]);
   byProject.get(row.project).push(row);
  }
  for(const [project,items] of byProject){
   const group=document.createElement('optgroup');group.label=project;
   for(const item of items){const option=document.createElement('option');option.value=item.path;option.textContent=`${project} · ${item.label}`;group.append(option);}
   picker.append(group);
  }
  const selected=requested?rows.find(row=>row.path===requested):rows[0];
  if(!selected){const missing=new Option('Select an available report','',true,true);missing.disabled=true;picker.prepend(missing);}
  else picker.value=selected.path;

  if(catalog.oversized?.includes(requested)&&!selected)throw new Error(sizeNotice(catalog.size_limit_bytes));
  if(!selected)throw new Error('The requested report is unavailable. Select another report above.');
  if(selected.watch)await monitor(selected.path);
  const response=await fetch('/reports/'+selected.path.split('/').map(encodeURIComponent).join('/'),{cache:'no-store'});
  // A live run's report stays empty until its first checkpoint, so an empty body means "not yet".
  if(response.status===413)throw new Error(sizeNotice(catalog.size_limit_bytes));
  const body=response.ok?await response.text():'';
  if((!response.ok||!body.trim())&&selected.watch){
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
  if(!response.ok||!body.trim())throw new Error('The selected JSON report could not be loaded.');
  let report;
  try{report=JSON.parse(body)}catch{throw new Error('The selected JSON report is not valid JSON.')}
  if(report.schema_version!==8)throw new Error('Unsupported report schema. Expected a Cyberplexity schema 8 report.');
  if(!report.summary?.tests||!report.research||!Array.isArray(report.inventory?.manifests)){
   throw new Error('This report is incomplete. Select another report or restore the original JSON.');
  }
  await renderReport(report);
 }catch(error){fail(error.message||String(error));}
})();

// The server wraps the renderer in a function scope, so a fresh script tag can render a newer report.
function renderReport(report){
 window.cyberplexityApp?.teardown();
 document.getElementById('data').textContent=JSON.stringify(report);
 document.querySelectorAll('script[data-renderer]').forEach(old=>old.remove());
 return new Promise((resolve,reject)=>{
  const script=document.createElement('script');script.src='/assets/app.js';script.dataset.renderer='';
  script.onload=resolve;script.onerror=()=>reject(new Error('The report renderer could not be loaded.'));
  document.body.append(script);
 });
}

async function fetchReport(key){
 const response=await fetch('/reports/'+key.split('/').map(encodeURIComponent).join('/'),{cache:'no-store'});
 if(!response.ok)return null;
 const report=await response.json();
 if(report.schema_version!==8||!report.summary?.tests||!report.research||!Array.isArray(report.inventory?.manifests))return null;
 return report;
}

// Swap in a newer checkpoint without reloading. Wait while the reader is open, a field
// has focus or review edits are unsaved, so the update never discards what the user is doing.
async function refreshReport(key,force=false){
 const app=window.cyberplexityApp;
 const busy=document.querySelector('dialog[open]')||(document.activeElement&&document.activeElement!==document.body&&document.activeElement.matches('input,select,textarea'))||app?.edited();
 if(!force&&(busy||document.hidden))return false;
 const report=await fetchReport(key);
 if(!report)return false;
 const x=window.scrollX,y=window.scrollY;
 await renderReport(report);
 window.scrollTo(x,y);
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
  ['context','Context'],['forge','Project tracker'],['local','Local'],['responses','Agent']]);
 const tool=labels.get(endpoint);
 const stage=tool&&tool.toLowerCase()!==name.toLowerCase()?tool+' / '+name:name;
 return 'Last active · '+stage+(p.last_model?' · '+p.last_model:'')+' · ';
}

async function monitor(key){
 const el=name=>document.getElementById('live-'+name);
 document.getElementById('monitor').hidden=false;
 let initial,paused=false,pending=false,stamp=0,elapsed=0,running=false;
 const clock=()=>{
  const seconds=elapsed+(running?Math.floor((Date.now()-stamp)/1000):0);
  el('time').textContent=[Math.floor(seconds/3600),Math.floor(seconds/60)%60,seconds%60].map(v=>String(v).padStart(2,'0')).join(':');
 };
 async function update(){
  if(paused||pending)return;
  pending=true;
  try{
   const response=await fetch('/api/progress?report='+encodeURIComponent(key),{cache:'no-store'});
   if(!response.ok)throw new Error();
   const p=await response.json();
   if(paused)return;
   stamp=Date.now();elapsed=p.elapsed;running=p.status==='running';clock();
   el('status').textContent=running?'Live · Intermediate report':p.status==='output ready'?'Final output available':p.status==='stopped'?(p.snapshot?'Stopped · Partial report':'Ended without a report · See the run log'):'Status unavailable';
   el('status').classList.toggle('running',running);
   el('wave').textContent=p.wave?'Wave '+p.wave:'Preparing report';
   el('count').textContent=p.total?p.done+' / '+p.total+' passes recorded · '+Math.max(0,p.total-p.done)+' pending'+(p.failed?' · '+p.failed+' failed':''):p.done?p.done+' passes recorded · Total unavailable':'Waiting for a wave total';
   const bar=el('bar');
   if(p.total){bar.max=p.total;bar.value=p.done}else bar.removeAttribute('value');
   el('tools').textContent=p.tools.length?'Running · '+p.tools.join(' + '):'No active worker observed';
   el('events').textContent=p.passes+' passes overall · '+p.events+' API events · '+p.errors+' errors';
   el('spend').textContent=liveSpendText(p);
   const saved=new Date(p.updated*1000).toLocaleTimeString();
   el('saved').textContent=lastActivity(p)+'Checkpoint '+saved;
   if(p.size_limit_bytes){
    el('events').textContent=sizeNotice(p.size_limit_bytes);
    el('count').textContent='Progress data incomplete';
    bar.removeAttribute('value');
   }
   el('stop').hidden=!p.stoppable;
   el('logbox').hidden=!p.log&&!p.command;
   el('command').textContent=p.command?p.command.join(' '):'';
   if(el('log').textContent!==p.log)el('log').textContent=p.log||'';
   if(initial===undefined)initial=p.snapshot;
   if(p.snapshot&&initial!==p.snapshot){
    el('refresh').textContent='Load newer report';
    el('refresh').classList.add('new');
    if(await refreshReport(key)){
     initial=p.snapshot;
     el('refresh').textContent='Refresh report';
     el('refresh').classList.remove('new');
    }
   }
  }catch{
   running=false;
   el('status').textContent='Updates unavailable · Retrying';
   el('status').classList.remove('running');
   el('tools').textContent='Activity unavailable';
  }finally{pending=false}
 }
 el('refresh').onclick=async()=>{
  if(window.cyberplexityApp?.edited()&&!confirm('Loading the newer report discards unsaved review edits. Continue?'))return;
  if(!await refreshReport(key,true)){location.reload();return}
  el('refresh').textContent='Refresh report';el('refresh').classList.remove('new');initial=undefined;update();
 };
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
 await update();
 setInterval(update,5000);
 setInterval(clock,1000);
}
