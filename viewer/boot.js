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
  if(!rows.length){fail('Add JSON reports under reports/<project>/ and reload.');return;}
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
  picker.addEventListener('change',()=>{location.href='/?report='+encodeURIComponent(picker.value);});
  if(!selected)throw new Error('The requested report is unavailable. Select another report above.');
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
