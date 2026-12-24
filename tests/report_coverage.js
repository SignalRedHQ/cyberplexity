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
