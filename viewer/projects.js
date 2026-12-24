'use strict';
function projectView(catalog,params,picker,content){
 const get=id=>document.getElementById(id);
 const dialog=get('project-dialog'),form=get('project-form'),source=get('repo-source'),name=get('folder-name');
 const preview=()=>{get('folder-preview').textContent='reports/'+(name.value||'my-project')+'/'};
 let edited=false;
 get('new-project').onclick=()=>{preview();dialog.showModal()};
 get('close-project').onclick=get('cancel-project').onclick=()=>dialog.close();
 source.oninput=()=>{
  if(!edited)name.value=source.value.trim().replace(/\/+$/,'').split('/').pop().replace(/\.git$/i,'').replace(/[^a-zA-Z0-9_.-]+/g,'-').replace(/^[_.-]+/,'').slice(0,80);
  preview();
 };
 name.oninput=()=>{edited=!!name.value;preview()};
 form.onsubmit=async event=>{
  event.preventDefault();
  const submit=form.querySelector('[type=submit]');
  submit.disabled=true;
  get('project-error').textContent='';
  try{
   const response=await fetch('/api/projects',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({name:name.value.trim(),repository:source.value.trim(),order:get('report-order').value})});
   const result=await response.json();
   if(!response.ok)throw new Error(result.error||'Could not create the project.');
   location.href='/?project='+encodeURIComponent(result.name);
  }catch(error){get('project-error').textContent=error.message}
  finally{submit.disabled=false}
 };
 const projects=catalog.projects||[],rows=catalog.reports||[];
 const selected=params.get('project')??(!rows.length?projects[0]?.name:null);
 const group=document.createElement('optgroup');
 group.label='Projects';
 for(const project of projects){
  const option=new Option(project.name,'project:'+project.name);
  option.dataset.project=project.name;
  group.append(option);
 }
 if(projects.length)picker.append(group);
 const byProject=new Map();
 for(const row of rows){
  if(!byProject.has(row.project))byProject.set(row.project,[]);
  byProject.get(row.project).push(row);
 }
 for(const [project,items] of byProject){
  const reports=document.createElement('optgroup');
  reports.label=project;
  // The friendly name drops punctuation and extensions. Fall back to the
  // actual filename when it cannot distinguish files in this folder.
  const counts=new Map();
  for(const item of items)counts.set(item.label,(counts.get(item.label)||0)+1);
  for(const item of items){
   if(!item.label?.trim()||counts.get(item.label)>1)item.label=item.path.split('/').pop();
   reports.append(new Option(project+' · '+item.label,item.path));
  }
  picker.append(reports);
 }
 picker.disabled=!picker.options.length;
 picker.addEventListener('change',()=>{
  const project=picker.selectedOptions[0]?.dataset.project;
  const destination=project?'/?project='+encodeURIComponent(project):'/?report='+encodeURIComponent(picker.value);
  // If navigation is cancelled (for example, to keep unsaved changes),
  // the picker must still identify the visible document.
  picker.value=picker.dataset.current||'';
  location.href=destination;
 });
 // Keep explicit requests, even when the library has no readable reports.
 if(params.has('report'))return false;
 const current=projects.find(item=>item.name===selected);
 if(!current&&(params.has('project')||rows.length))return false;
 get('save').hidden=get('theme').hidden=true;
 get('project').textContent=current?.name||'Projects';
 get('section').textContent='Reports';
 content.replaceChildren();
 const card=document.createElement('section');
 card.className='panel project-home';
 content.append(card);
 function add(tag,text){const el=document.createElement(tag);el.textContent=text;card.append(el);return el}
 if(!current){
  add('h1','Your report library');
  add('p','Create a project to organize reports in a local folder.');
  add('button','New project').onclick=()=>get('new-project').click();
  return true;
 }
 picker.value=picker.dataset.current='project:'+current.name;
 const reports=rows.filter(row=>row.project===current.name&&!row.run);
 if(current.order==='alphabetical')reports.sort((a,b)=>a.label.localeCompare(b.label));
 add('h1',current.name);
 add('p',current.repository);
 add('code','reports/'+current.name+'/');
 add('button','▶ Run review').onclick=()=>get('new-run').click();
 add('h2',reports.length?'Saved reports':'No saved reports yet');
 if(!reports.length)add('p','Run a review, or place a schema 8 checkpoint or final report (.json or .json.gz) in this folder and refresh the list.');
 for(const row of reports){
  const link=add('a',row.label+' ↗');
  link.href='/?report='+encodeURIComponent(row.path);
  if(row.source_campaign_state)add('small','Source campaign · '+row.source_campaign_state.replaceAll('_',' '));
  if(row.kind==='Source review')add('small',row.breachloom_attached?'Breachloom results attached · '+(row.breachloom_status||'status unknown'):'Breachloom results not attached to this report');
 }
 add('button','Refresh list').onclick=()=>location.reload();
 fetch('/api/runs',{cache:'no-store'}).then(response=>response.json()).then(data=>{
  const runs=(data.runs||[]).filter(run=>run.project===current.name);
  if(!runs.length)return;
  add('h2','Runs');
  for(const run of runs){
   const text=run.name+' · '+run.mode+' · '+(run.status==='finished'?'Local process finished':run.status)+' · '+new Date(run.started*1000).toLocaleString()+(run.commit?' · commit '+run.commit.slice(0,12)+(run.clean_copy?' (committed files only)':''):'');
   const openable=rows.some(row=>row.path===run.report);
   const line=add(openable?'a':'span',text+(openable?' ↗':''));
   if(openable)line.href='/?report='+encodeURIComponent(run.report);
   if(run.log)add('pre',run.log).className='run-log';
  }
 }).catch(()=>{});
 return true;
}
