'use strict';
// Run dialog. Every control below the fixed fields is built from /api/run-options,
// which lists one entry per CLI flag, so new flags need no markup here.
function runView(catalog,params){
 const get=id=>document.getElementById(id);
 const make=(tag,text,cls)=>{const el=document.createElement(tag);if(text)el.textContent=text;if(cls)el.className=cls;return el};
 const dialog=get('run-dialog'),form=get('run-form'),open=get('new-run');
 const project=get('run-project'),mode=get('run-mode'),submit=form.querySelector('[type=submit]');
 const projects=catalog.projects||[];
 const MODES={offline:'Offline baseline · local inventory and imported scanner evidence, no API calls',
  online:'Online · adds Perplexity Search documentation lookups',
  agent:'Agent · Agent planning and summary, Search research, Decisions triage',
  full:'Full · Agent plus Context, model routing, source index and iterative source-audit waves',
  decider:'Decider · rank quality and license issues with Decisions only'};
 const fields=[];
 let schema;
 open.hidden=!projects.length;
 for(const item of projects)project.append(new Option(item.name,item.name));
 const lines=el=>el.value.split('\n').map(v=>v.trim()).filter(Boolean);

 function field(o){
  const check=o.kind==='bool'||o.kind==='output';
  const wrap=make('label',null,check?'check':'');
  let input,read;
  if(check){
   input=make('input');input.type='checkbox';input.checked=!!o.default&&(o.flag!=='threat-analysis'||schema.semgrep);
   wrap.append(input,make('span',o.label));
   read=()=>input.checked||undefined;
  }else if(o.kind==='multi'){
   const box=make('fieldset');box.append(make('legend',o.label));
   const boxes=o.choices.map(id=>{const l=make('label',null,'check'),c=make('input');c.type='checkbox';c.value=id;l.append(c,make('span',id));box.append(l);return c});
   if(!boxes.length)box.append(make('small','No specialist packs found.'));
   read=()=>{const v=boxes.filter(c=>c.checked).map(c=>c.value);return v.length?v:undefined};
   input=box;
   const holder=make('div');holder.append(box);
   return {o,wrap:holder,input,read};
  }else{
   wrap.append(make('span',o.label));
   if(o.kind==='choice'||o.kind==='report'){
    input=make('select');
    if(o.kind==='report'){
     input.append(new Option('Not used',''));
     for(const row of catalog.reports||[])if(!row.watch)input.append(new Option(row.project+' · '+row.label,row.path));
    }else for(const c of o.choices)input.append(new Option(c||'Automatic',c,false,c===(o.default||'')));
    read=()=>input.value===(o.default||'')?undefined:input.value;
   }else if(o.kind==='list'||o.kind==='paths'){
    input=make('textarea');input.rows=2;
    input.placeholder=o.kind==='paths'?'One absolute path per line':'One per line';
    read=()=>{const v=lines(input);return v.length?v:undefined};
   }else if(o.kind==='int'){
    input=make('input');input.type='number';input.min=o.min;input.max=o.max;input.step=1;
    if(o.default!=null)input.value=o.default;
    read=()=>input.value===''?undefined:Number(input.value);
   }else{
    input=make('input');input.maxLength=o.kind==='path'?2048:o.max||300;
    if(o.kind==='path')input.placeholder=o.dir?'/absolute/path/to/folder':'/absolute/path/to/file';
    read=()=>input.value.trim()||undefined;
   }
   wrap.append(input);
  }
  if(o.help)wrap.append(make('small',o.help));
  return {o,wrap,input,read};
 }

 function refresh(){
  const current=projects.find(item=>item.name===project.value);
  get('run-source').textContent=current?current.repository:'';
  get('run-checkout').hidden=!current||/^(\/|~\/)/.test(current.repository);
  get('run-codeql').disabled=!get('run-scan').checked;
  if(!schema)return;
  const checked=Object.fromEntries(fields.filter(f=>f.o.kind==='bool'||f.o.kind==='output').map(f=>[f.o.flag,f.input.checked]));
  for(const f of fields){
   f.wrap.hidden=!!f.o.modes&&!f.o.modes.includes(mode.value);
   const off=!!f.o.needs&&!checked[f.o.needs];
   for(const c of f.wrap.querySelectorAll('input,select,textarea'))c.disabled=off;
   f.wrap.classList.toggle('off',off);
  }
  for(const group of get('run-groups').children)group.hidden=![...group.querySelectorAll('.run-grid>*')].some(el=>!el.hidden);
  const notes=[];
  if(!schema.binary)notes.push('The harness binary is missing. Run cargo build --release in the Cyberplexity folder, then reopen this dialog.');
  if(mode.value!=='offline'&&!schema.key)notes.push('No PERPLEXITY_API_KEY was found in the environment or in .env. Set one, or choose a Perplexity .env file under Advanced options.');
  if(!schema.semgrep)notes.push('Semgrep was not found on PATH, so Threat analysis starts unticked. A run with it ticked fails until Semgrep is installed.');
  if(mode.value==='full')notes.push('Full mode can run bounded project tests on this computer while validating a wave. Set Validation engine to none under Advanced options → Source audit to prevent that.');
  get('run-note').replaceChildren(...notes.map(text=>make('span',text)));
  submit.disabled=!schema.binary;
 }

 async function load(){
  if(schema)return;
  const response=await fetch('/api/run-options',{cache:'no-store'});
  if(!response.ok)throw new Error('Could not load the run options.');
  schema=await response.json();
  for(const name of schema.modes)mode.append(new Option(MODES[name]||name,name,false,name==='full'));
  const groups=new Map();
  for(const o of schema.options){
   const f=field(o);
   fields.push(f);
   if(o.basic){get('run-basic').append(f.wrap);continue}
   if(!groups.has(o.group)){
    const box=make('details',null,'run-group'),grid=make('div',null,'run-grid');
    box.append(make('summary',o.group),grid);
    get('run-groups').append(box);
    groups.set(o.group,grid);
   }
   groups.get(o.group).append(f.wrap);
  }
  form.addEventListener('change',refresh);
 }

 open.onclick=async()=>{
  get('run-error').textContent='';
  const wanted=params.get('project')||(params.get('report')||'').split('/')[0];
  if(projects.some(item=>item.name===wanted))project.value=wanted;
  dialog.showModal();
  try{await load()}catch(error){get('run-error').textContent=error.message}
  refresh();
 };
 get('close-run').onclick=get('cancel-run').onclick=()=>dialog.close();
 form.onsubmit=async event=>{
  event.preventDefault();
  const options={};
  for(const f of fields){
   if(f.wrap.hidden||f.wrap.classList.contains('off'))continue;
   const value=f.read();
   if(value!==undefined)options[f.o.flag]=value;
  }
  const body={project:project.value,mode:mode.value,options,update_checkout:get('run-update').checked,
   scan:get('run-scan').checked,codeql_eligible:get('run-scan').checked&&get('run-codeql').checked};
  if(get('run-name').value.trim())body.name=get('run-name').value.trim();
  if(get('run-instructions').value.trim())body.instructions=get('run-instructions').value;
  const label=submit.textContent;
  submit.disabled=true;submit.textContent='Preparing source and starting…';
  get('run-error').textContent='';
  try{
   const response=await fetch('/api/runs',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
   const result=await response.json().catch(()=>({}));
   if(!response.ok)throw new Error(result.error||'Could not start the review.');
   location.href='/?report='+encodeURIComponent(result.report);
  }catch(error){
   get('run-error').textContent=error.message;
   submit.disabled=false;submit.textContent=label;
  }
 };
}
