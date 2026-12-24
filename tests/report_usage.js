'use strict';
const assert=require('node:assert/strict');
const {readFileSync}=require('node:fs');
const {runInNewContext}=require('node:vm');
const test=require('node:test');

function renderer(){
 const ui={d:{},esc:String};
 for(const file of ['trace','workflow'])runInNewContext(readFileSync(__dirname+'/../ui/'+file+'.js','utf8'),ui);
 return ui;
}

test('usage totals distinguish prices, estimates, and missing data',()=>{
 const ui=renderer();
 const totals=ui.eventTotals([
  {cost_usd:0},
  {usage:{cost:{total_cost:.25,basis:'list_rate'}},cost_usd:20},
  {usage:{cost:.5}},
  {usage:{total_cost:.125}},
  {cost_usd:.125,basis:'List rate'},
  {usage:{cost:null}},
  {cost_usd:-1},{cost_usd:'0'},{cost_usd:false},{cost_usd:Infinity}
 ]);
 assert.equal(totals.known,1);
 assert.equal(totals.estimated,.375);
 assert.equal(totals.missing,5);
});

test('activity counts distinct recorded calls and keeps other events separate',()=>{
 const ui=renderer();
 const repeated={ledger_sha256:'one',api_events:[{endpoint:'v1/agent',cost_usd:.2}]};
 const report={trace:[{component:'Search',cost_usd:0}],requests_attempted:3,security_review:{
  perplexity_audit:repeated,audit_addenda:[repeated,{ledger_sha256:'two',api_events:[
   {endpoint:'local'},{endpoint:'forge'},{endpoint:'new-component'},{endpoint:'/v1/decisions',cost_usd:0}]}]}};
 const summary=ui.savedActivity(report);
 assert.equal(summary.count,3);
 assert.equal(summary.other,1);
 assert.equal(summary.local,2);
 assert.equal(summary.auditBy.Agent.length,1);
 assert.equal(summary.byComponent('Decisions').length,1);
 assert.equal(summary.unpriced,false);
 assert.equal(ui.activityLabel(summary,{}),'3 API calls recorded · 2 attempts without trace · 1 unclassified event');
});

test('workload uses actual report rules and file counts',()=>{
 const rows=renderer().workloadRows([{rule:'layout',file:'one'},{rule:'layout',file:'one'},
  {rule:'layout',file:'two'},{rule:'documentation',file:'one'}]);
 assert.deepEqual(Array.from(rows,r=>Array.from(r)),[['layout','2','3'],['documentation','1','1']]);
});
