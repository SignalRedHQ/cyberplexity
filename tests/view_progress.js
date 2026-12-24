'use strict';
const assert=require('node:assert/strict');
const {readFileSync}=require('node:fs');
const {runInNewContext}=require('node:vm');
const test=require('node:test');

const boot=readFileSync(__dirname+'/../viewer/boot.js','utf8');
const ui={};
runInNewContext(boot.slice(boot.indexOf('function liveSpendText('),boot.indexOf('async function monitor(')),ui);

test('progress shows total known spend without counting estimates twice',()=>{
 assert.equal(ui.liveSpendText({reported_usd:null}),'Spend unavailable');
 assert.equal(ui.liveSpendText({known_usd:1.5,reported_usd:1,estimated_usd:.5,unpriced_requests:1}),
  'Known spend · $1.50 · $0.50 estimated · 1 unpriced call');
 assert.equal(ui.liveSpendText({reported_usd:0}),'Known spend · $0.00');
});

test('recorded activity names the actual component',()=>{
 assert.equal(ui.lastActivity({last_endpoint:'v1/decisions',last_stage:'example'}),
  'Last active · Decisions / example · ');
 assert.equal(ui.lastActivity({last_stage:'render',last_endpoint:'local'}),'Last active · Local / render · ');
 assert.equal(ui.lastActivity({last_stage:'search',last_endpoint:'search'}),'Last active · search · ');
 assert.equal(ui.lastActivity({}),'');
});

test('finished output never shows pending work or a waiting animation',()=>{
 const p={status:'stopped',wave:2,done:1,total:4,passes:1,events:2,errors:1,failed:1,stale:true,updated:1};
 const labels=ui.progressLabels(p);
 assert.match(labels.count,/3 unrecorded · 1 failed/);
 assert.match(labels.saved,/Last readable counters/);
 assert.equal(labels.events,'1 pass overall · 2 events · 1 error');
 const saved=ui.progressLabels({...p,status:'output ready',wave:0,total:0,done:0,failed:0});
 assert.equal(saved.wave,'Output saved');
 assert.equal(saved.hideBar,true);
 assert.doesNotMatch(saved.count,/Waiting|pending/);
});
