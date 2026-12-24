'use strict';
const assert=require('node:assert/strict');
const {readFileSync}=require('node:fs');
const {runInNewContext}=require('node:vm');
const test=require('node:test');

function renderer(){
 const ui={mdTitle:String,markdown:String,readerField:(title,body)=>title+body,
  referenceLink:(url,text)=>text,auditRows:(review,key)=>review[key],
  esc:value=>String(value).replaceAll('<','&lt;').replaceAll('>','&gt;')};
 for(const file of ['bugs','workflow'])runInNewContext(readFileSync(__dirname+'/../ui/'+file+'.js','utf8'),ui);
 return ui;
}
const issue=(score,checked=true)=>({id:'F1',severity:'medium',title:'Example',
 triage:{public_checked:checked,publicly_known:score}});

test('prior report badges require a completed lookup and a numeric probability',()=>{
 const ui=renderer();
 for(const item of [{},issue(.9,false),issue(.9,'false'),...[-1,1.001,null,NaN,'1',Infinity].map(score=>issue(score))]){
  assert.equal(ui.priorReportBadge(item),'');
 }
 assert.match(ui.priorReportBadge(issue(0)),/<b>0%<\/b>/);
 assert.match(ui.priorReportBadge(issue(.001)),/&lt;1%/);
 assert.match(ui.priorReportBadge(issue(.999)),/&gt;99%/);
 assert.match(ui.priorReportBadge(issue(1)),/<b>100%<\/b>/);
 assert.doesNotMatch(ui.priorReportBadge(issue(.5)),/Likely known/);
});

test('overview, finding and modal share the estimate and preserve status, links and evidence',()=>{
 const ui=renderer(),item=issue(.923);
 item.triage.public_sources=[{title:'Release notes'}];
 item.triage.tracker_items=[{number:7,kind:'Issue',title:'Example'}];
 const badge=ui.priorReportBadge(item);
 assert.match(badge,/Likely known<b>92%/);
 assert.match(badge,/aria-label="92% estimated likelihood/);
 const overview=ui.riskOverview({source_supported_candidates:[item]});
 assert.ok(overview.includes(badge));
 assert.match(overview,/#bugs\/finding\/source\/F1/);
 const [row,modal]=ui.reportItem('source',item,'Source only',[]).split('<template>');
 for(const part of [row,modal]){
  assert.ok(part.includes(badge));
  assert.match(part,/Source only/);
 }
 assert.match(modal,/Release notes/);
 assert.match(modal,/Issue #7/);
});

test('unscored lookups retain references and low scores never promise novelty',()=>{
 const ui=renderer(),item=issue(null);
 item.triage.public_sources=[{title:'Example reference'}];
 assert.match(ui.publicExposure(item),/Example reference/);
 assert.match(ui.priorReportBadge(issue(.12)),/Prior report<b>12%/);
 assert.match(ui.publicExposure(issue(.12)),/does not establish/);
});

test('duplicate records are archived separately from unresolved rows',()=>{
 const ui=renderer();
 const {open,duplicates}=ui.unresolvedGroups({unresolved_hypotheses:[
  {id:'A',state:'duplicate_candidate',duplicate_of:'X'},{id:'B'}]});
 assert.equal(open.length,1);
 assert.equal(open[0].id,'B');
 assert.equal(duplicates[0].duplicate_of,'X');
});

test('workflow reports estimates only when the denominator was recorded',()=>{
 const ui=renderer();
 ui.fmt=String;
 assert.equal(ui.priorReportNote({supported_candidates:2}),'');
 assert.equal(ui.priorReportNote({supported_candidates:3,supported_without_public_estimate:2}),
  '1/3 leads with a prior-report estimate');
});
