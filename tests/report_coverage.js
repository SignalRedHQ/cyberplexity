'use strict';
const assert=require('node:assert/strict');
const {readFileSync}=require('node:fs');
const {runInNewContext}=require('node:vm');
const test=require('node:test');

function renderer(d){
 const ui={d,esc:String,fmt:String,badge:String,blank:String,panel:(title,html)=>title+' '+html,
  table:(headers,rows)=>rows.flat().join(' ')};
 const app=readFileSync(__dirname+'/../ui/app.js','utf8');
 runInNewContext(app.slice(app.indexOf('function selectionWarning('),app.indexOf('function overview(')),ui);
 runInNewContext(readFileSync(__dirname+'/../ui/economy.js','utf8'),ui);
 return ui;
}

test('old selector failures remain distinguishable from negative decisions',()=>{
 const section_selection={state:'agent_unavailable',sections:[{id:'example',activation:'not_selected'}]};
 const ui=renderer({section_selection});
 assert.match(ui.sectionSelectionPanel(),/decision unavailable/);
 section_selection.state='agent_decided';
 assert.match(ui.sectionSelectionPanel(),/not selected/);
 assert.equal(ui.selectionWarning(section_selection),'');
});

test('selection limits and missing decisions are visible without creating a game panel',()=>{
 const ui=renderer({section_selection:{state:'agent_incomplete',warning:'One missing decision',
  sections:[{id:'example',activation:'decision_unavailable',signal_count:24,sample_limit_reached:true}]}});
 const html=ui.sectionSelectionPanel();
 assert.match(html,/One missing decision/);
 assert.match(html,/24 limit reached/);
 assert.equal(ui.economyPanel(), '');
});

test('legacy reports retain saved amounts and an empty section remains readable',()=>{
 const game_economy={games:[],coverage:{calculated:0}};
 const ui=renderer({game_economy});
 assert.match(ui.economyPanel(true),/did not establish expected returns/);
 game_economy.games.push({name:'Example',ev:{expected_net:1.25,unit:'points',expected_gross:2.25,cost:1}});
 game_economy.coverage.calculated=1;
 assert.match(ui.economyPanel(true),/1.25 points/);
});

test('coverage panels distinguish recorded zeros and missing receipts',()=>{
 const app=readFileSync(__dirname+'/../ui/app.js','utf8');
 const ui={fmt:String,esc:String,readableState:String,panel:(title,body)=>title+body};
 runInNewContext(app.slice(app.indexOf('function scannerCoverageText('),app.indexOf('function diagnosticsPanel(')),ui);
 const coverage={historical_fix_review:{fixes_in_current_source:2,fixes_source_reviewed:1}};
 assert.match(ui.supplyChainOverview({coverage}),/Separate check counts were not recorded/);
 Object.assign(coverage.historical_fix_review,{fixes_bypass_checked:1,fixes_similar_paths_checked:0,fixes_both_checks_complete:0});
 assert.match(ui.supplyChainOverview({coverage}),/Patched path 1 · Similar paths 0 · Both 0/);
 delete coverage.historical_fix_review;
 coverage.cross_project_equivalence={assessments:2,areas_with_assessment:1,unknown:2};
 assert.match(ui.supplyChainOverview({coverage}),/2 unknown/);
 coverage.scanner_findings={triaged:3,total:3};
 assert.equal(ui.scannerCoverageText({coverage},3,0),'3/3 scored by Decider · 0 source-dismissed');
});

test('area history pages all visits and filters across older pages',()=>{
 const app=readFileSync(__dirname+'/../ui/app.js','utf8');
 const nodes={};
 const section={querySelector:key=>nodes[key]??={value:''}};
 const ui={...renderer({}),$:()=>({insertAdjacentHTML(){},lastElementChild:section}),formatReportText(){}};
 runInNewContext(app.slice(app.indexOf('function areaHistory('),app.indexOf('function auditCases(')),ui);
 const rows=Array.from({length:91},(_,i)=>({prefix:'unit-'+i,wave:1}));
 rows[5].note='historical record';
 rows.push({prefix:'unit-5',wave:2});
 const groups=ui.areaHistory(rows);
 assert.equal(groups.length,91);
 assert.deepEqual(Array.from(groups[0],v=>v.wave),[2,1]);
 ui.pagedTablePanel('History','',['Area'],groups,group=>[group[0].prefix]);
 const more=nodes['.page-more'],search=nodes['.page-search'],output=nodes['.page-results'];
 assert.match(nodes['.page-count'].textContent,/40 of 91/);
 assert.equal(more.hidden,false);
 more.onclick();more.onclick();
 assert.equal(more.hidden,true);
 assert.match(output.innerHTML,/unit-0\b/);
 search.value='historical record';search.oninput();
 assert.equal(output.innerHTML,'unit-5');
 search.value='unit-0';search.oninput();
 assert.equal(output.innerHTML,'unit-0');
});

test('references require recorded attribution and preserve the full list',()=>{
 const app=readFileSync(__dirname+'/../ui/app.js','utf8');
 const ui={...renderer({}),referenceLink:(_,title)=>title};
 runInNewContext(app.slice(app.indexOf('function agentReferencePanel('),app.indexOf('function plan(')),ui);
 const references=Array.from({length:19},(_,i)=>({title:'document-'+i}));
 const research={suggested_plan:'summary',references};
 assert.doesNotMatch(ui.agentReferencePanel(research),/document-/);
 assert.match(ui.agentReferencePanel({...research,agent_references:references}),/document-18/);
});

test('collapsed records retain the last saved entry and escape path text',()=>{
 const bugs=readFileSync(__dirname+'/../ui/bugs.js','utf8');
 const ui={...renderer({}),disclosure:(label,n)=>label+' '+n,esc:v=>String(v).replaceAll('<','&lt;')};
 runInNewContext(bugs.slice(bugs.indexOf('function dependencyPaths('),bugs.indexOf('function showSecurityBugs(')),ui);
 const paths=ui.dependencyPaths(['a','b','c','<last>']);
 assert.match(paths,/Additional dependency paths 2/);
 assert.match(paths,/&lt;last>/);
 assert.doesNotMatch(paths,/<last>/);
 runInNewContext(readFileSync(__dirname+'/../ui/workflow.js','utf8'),ui);
 const items=Array.from({length:31},(_,i)=>'row-'+i);
 assert.match(ui.workflowPreview(items,8,'More',String,true),/row-30/);
 assert.match(ui.workflowPreview(items,6,'More',String),/row-30/);
 assert.equal(ui.workflowPreview([],8,'More',String,true),'');
});
