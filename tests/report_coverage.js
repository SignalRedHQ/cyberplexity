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
