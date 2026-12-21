'use strict';
// Run dialog. Every control below the fixed fields is built from /api/run-options,
// which lists one entry per CLI flag, so new flags need no markup here.
function runView(catalog,params){
 const get=id=>document.getElementById(id);
 const make=(tag,text,cls)=>{const el=document.createElement(tag);if(text)el.textContent=text;if(cls)el.className=cls;return el};
 const dialog=get('run-dialog'),form=get('run-form'),open=get('new-run');
 const project=get('run-project'),mode=get('run-mode'),submit=form.querySelector('[type=submit]');
 const projects=catalog.projects||[];
 // Label, what it does, and what leaves this computer.
 const MODES={full:['Full review (recommended)','Everything in Agent mode, plus documentation lookups, a source index and iterative source-audit waves that read the code area by area.','Source excerpts, your instructions and search queries go to Perplexity.'],
  agent:['Agent','Agent planning and summary, Search research and Decisions triage. No source-audit waves.','Evidence summaries, your instructions and search queries go to Perplexity.'],
  online:['Online','The offline baseline plus Perplexity Search documentation lookups.','Search queries about observed technologies go to Perplexity.'],
  offline:['Offline baseline','Local inventory, policy checks and imported scanner evidence.','No Perplexity key is needed. Enabled scanners may contact external services.'],
  decider:['Decider','Ranks quality and license issues with Decisions only.','Issue summaries go to Perplexity.']};
 const fields=[];
 let schema,source={};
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
   }else if(o.kind==='int'||o.kind==='usd'){
    input=make('input');input.type='number';input.min=o.min;input.max=o.max;input.step=o.step||1;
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

 const plural=(n,word)=>n+' '+word+(n===1?'':'s');
 const value=flag=>{const f=fields.find(f=>f.o.flag===flag);return f&&!f.wrap.hidden?f.input.value:undefined};

 // Fetched per project: what a run would read from a local folder.
 async function inspect(){
  const name=project.value;
  source={};
  try{
   const response=await fetch('/api/run-source?project='+encodeURIComponent(name),{cache:'no-store'});
   if(response.ok&&project.value===name)source=await response.json();
  }catch(error){}
  get('run-clean-copy').checked=false;
  refresh();
 }

 function status(){
  const rows=[];
  const add=(level,text)=>rows.push(make('span',text,level));
  const cloud=get('run-where').value==='cloud';
  if(!cloud&&!schema.binary)add('stop','The harness binary is missing. Run cargo build --release in the Cyberplexity folder, then reopen this dialog.');
  if(mode.value!=='offline'){
   const key=schema.key_source||{};
   if(cloud)add('ok','Cloud reviews use the Perplexity credential vault.');
   else if(value('perplexity-env-file')?.trim())add('ok','Using the selected Perplexity environment file.');
   else if(!key.source)add('stop','Set PERPLEXITY_API_KEY in .env or the shell, or select a file under Advanced options → Perplexity research.');
   else add('ok','Perplexity key: '+(key.source==='environment'?'from the environment the viewer was started in.':'from .env in the Cyberplexity folder.'));
  }
  if(schema.codeql_disabled&&get('run-scan').checked)add('warn','The viewer environment has disabled CodeQL.');
  if(!cloud&&!schema.semgrep)add('warn','Semgrep was not found on PATH, so Threat analysis starts unticked. A run with it ticked fails until Semgrep is installed.');
  if(source.missing)add('stop','The project folder no longer exists.');
  get('run-status').replaceChildren(...rows);
 }

 function summary(){
  const parts=[MODES[mode.value]?MODES[mode.value][0]:mode.value];
  const cloud=get('run-where').value==='cloud';
  get('run-where-help').textContent=cloud?'The same review runs in a Perplexity Computer cloud session and the report comes back here. It fetches pushed commits by Git and uses the Perplexity key saved in your credential vault.':'The harness and scanners run on this computer.';
  if(cloud)parts.push('in Perplexity Cloud');
  if(get('run-scan').checked)parts.push('scanners first');
  if(mode.value==='full'){
   const minutes=Number(value('audit-max-minutes')),waves=Number(value('audit-max-waves'));
   parts.push((minutes?'up to '+plural(minutes,'minute'):'no time limit')+' of source audit, '+(waves?'at most '+plural(waves,'wave'):'no wave limit'));
   const validation=value('audit-validation');
   parts.push(validation==='auto'||validation==='local'?'may run the project\'s own tests on this computer':validation==='none'?'never runs project code':'validation by '+validation);
  }
  const text=parts.join(' · ')+'. '+(MODES[mode.value]?MODES[mode.value][2]:'');
  get('run-summary').textContent=text+(mode.value==='offline'?'':' This spends Perplexity credits.');
 }

 function refresh(){
  const current=projects.find(item=>item.name===project.value);
  const local=!!current&&/^(\/|~\/)/.test(current.repository);
  get('run-source').textContent=current?current.repository:'';
  get('run-checkout').hidden=!current||local;
  get('run-clean').hidden=!(local&&source.git);
  const extra=[['untracked',source.untracked],['ignored',source.ignored],['modified',source.modified]].filter(([,n])=>n>0);
  const clean=get('run-clean-copy').checked;
  get('run-source-state').textContent=!local?'':source.missing?'':source.git===false?'Not a Git checkout: every file in the folder is read.'
   :source.git?'Commit '+source.commit+(extra.length?' · '+extra.map(([word,n])=>n+' '+word).join(', ')+(extra.reduce((sum,[,n])=>sum+n,0)===1?' entry':' entries')+(clean?' left out of this run':' will be read too'):' · working folder matches the commit'):'';
  get('run-source-state').className=extra.length&&!clean?'warn':'';
  if(schema?.codeql_disabled)get('run-codeql').checked=false;
  get('run-codeql').disabled=!!schema?.codeql_disabled||!get('run-scan').checked;
  get('run-codeql-private').disabled=!get('run-scan').checked||!get('run-codeql').checked;
  get('run-codeql-private-row').hidden=!get('run-scan').checked||!get('run-codeql').checked;
  if(!schema)return;
  const tools=schema.scanners||[];
  get('run-codeql-row').hidden=!!schema.codeql_disabled;
  const list=(rows)=>rows.map(tool=>tool.name+(tool.note?' ('+tool.note+')':'')).join(', ');
  const cloud=get('run-where').value==='cloud';
  const shown=tools.filter(tool=>tool.name!=='CodeQL'||get('run-codeql').checked);
  const ready=shown.filter(tool=>tool.ready),missing=shown.filter(tool=>!tool.ready);
  get('run-scanner-tools').textContent=!get('run-scan').checked?'Scanner step disabled.':
   cloud?'The cloud session checks scanner availability. See the report for what ran.':
   (ready.length?'Available here: '+list(ready)+'. ':'No selected scanner tools were found on this computer. ')+(missing.length?'Unavailable: '+list(missing)+'.':'');
  get('run-mode-help').textContent=MODES[mode.value]?MODES[mode.value][1]+' '+MODES[mode.value][2]:'';
  const noCodeql=!get('run-scan').checked||!get('run-codeql').checked;
  const checked=Object.fromEntries(fields.filter(f=>f.o.kind==='bool'||f.o.kind==='output').map(f=>[f.o.flag,f.input.checked]));
  for(const f of fields){
   f.wrap.hidden=(cloud&&f.o.flag==='perplexity-env-file')||!!f.o.modes&&!f.o.modes.includes(mode.value);
   const off=(noCodeql&&['codeql-query','codeql-database'].includes(f.o.flag))||!!f.o.needs&&!checked[f.o.needs];
   for(const c of f.wrap.querySelectorAll('input,select,textarea'))c.disabled=off;
   f.wrap.classList.toggle('off',off);
  }
  for(const group of get('run-groups').children)group.hidden=![...group.querySelectorAll('.run-grid>*')].some(el=>!el.hidden);
  status();
  summary();
  get('run-where').options[1].disabled=!schema.cloud;
  if(!schema.cloud){get('run-where').value='local';get('run-where').options[1].textContent='Perplexity Cloud (install the Perplexity CLI)';}
  submit.disabled=(!schema.binary&&get('run-where').value!=='cloud')||!!source.missing;
 }

 async function load(){
  if(schema)return;
  const response=await fetch('/api/run-options',{cache:'no-store'});
  if(!response.ok)throw new Error('Could not load the run options.');
  schema=await response.json();
  const order=Object.keys(MODES).filter(name=>schema.modes.includes(name)).concat(schema.modes.filter(name=>!MODES[name]));
  for(const name of order)mode.append(new Option(MODES[name]?MODES[name][0]:name,name,false,name==='full'));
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
  form.addEventListener('input',summary);
  project.addEventListener('change',()=>{
   clearProjectSettings();
   inspect();
  });
 }

 function clearProjectSettings(){
  get('run-codeql-private').checked=false;
  const selected=fields.find(f=>f.o.flag==='perplexity-env-file');
  if(selected)selected.input.value='';
 }

 open.onclick=async()=>{
  get('run-codeql-private').checked=false;
  get('run-error').textContent='';
  const wanted=params.get('project')||(params.get('report')||'').split('/')[0];
  if(projects.some(item=>item.name===wanted)&&project.value!==wanted){
   project.value=wanted;
   clearProjectSettings();
  }
  dialog.showModal();
  try{await load()}catch(error){get('run-error').textContent=error.message}
  refresh();
  inspect();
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
   where:get('run-where').value,scan:get('run-scan').checked,
   codeql_enabled:get('run-scan').checked&&get('run-codeql').checked,
   codeql_eligible:get('run-scan').checked&&get('run-codeql').checked&&get('run-codeql-private').checked};
  if(!get('run-clean').hidden&&get('run-clean-copy').checked)body.clean_copy=true;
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
