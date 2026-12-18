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

  if(!selected)throw new Error('The requested report is unavailable. Select another report above.');
  if(selected.watch)await monitor();
  const response=await fetch('/reports/'+selected.path.split('/').map(encodeURIComponent).join('/'),{cache:'no-store'});
  if(!response.ok)throw new Error('The selected JSON report could not be loaded.');
  const report=await response.json();
  if(report.schema_version!==8)throw new Error('Unsupported report schema. Expected a Cyberplexity schema 8 report.');
  if(!report.summary?.tests||!report.research||!Array.isArray(report.inventory?.manifests)){
   throw new Error('This report is incomplete. Select another report or restore the original JSON.');
  }
  document.getElementById('data').textContent=JSON.stringify(report);
  const script=document.createElement('script');script.src='/assets/app.js';
  script.onerror=()=>fail('The report renderer could not be loaded.');
  document.body.append(script);
 }catch(error){fail(error.message||String(error));}
})();

async function monitor(){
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
   const response=await fetch('/api/progress',{cache:'no-store'});
   if(!response.ok)throw new Error();
   const p=await response.json();
   if(paused)return;
   stamp=Date.now();elapsed=p.elapsed;running=p.status==='running';clock();
   el('status').textContent=running?'Live · Intermediate report':p.status==='output ready'?'Final output available':p.status==='stopped'?'Stopped · Partial report':'Status unavailable';
   el('status').classList.toggle('running',running);
   el('wave').textContent=p.wave?'Wave '+p.wave:'Preparing report';
   el('count').textContent=p.total?p.done+' / '+p.total+' passes recorded · '+Math.max(0,p.total-p.done)+' pending'+(p.failed?' · '+p.failed+' failed':''):'Waiting for a wave total';
   const bar=el('bar');
   if(p.total){bar.max=p.total;bar.value=p.done}else bar.removeAttribute('value');
   el('tools').textContent=p.tools.length?'Running · '+p.tools.join(' + '):'No active worker observed';
   el('events').textContent=p.passes+' passes overall · '+p.events+' API events · '+p.errors+' errors';
   const saved=new Date(p.updated*1000).toLocaleTimeString();
   el('saved').textContent=(p.last_stage?'Last active · Perplexity Agent / '+p.last_stage+(p.last_model?' · '+p.last_model:'')+' · ':'')+'Checkpoint '+saved;
   if(initial===undefined)initial=p.snapshot;
   if(p.snapshot&&initial!==p.snapshot){
    el('refresh').textContent='Load newer report';
    el('refresh').classList.add('new');
    if((!location.hash||location.hash==='#overview')&&window.scrollY<40&&!document.hidden&&!document.querySelector('dialog[open]')&&document.activeElement===document.body)location.reload();
   }
  }catch{
   running=false;
   el('status').textContent='Updates unavailable · Retrying';
   el('status').classList.remove('running');
   el('tools').textContent='Activity unavailable';
  }finally{pending=false}
 }
 el('refresh').onclick=()=>location.reload();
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
