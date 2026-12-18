'use strict';
const {readFileSync}=require('node:fs');
const {runInNewContext}=require('node:vm');
const assert=require('node:assert/strict');
const test=require('node:test');
const ui={URL};
runInNewContext(readFileSync(__dirname+'/../ui/context.js','utf8'),ui);

test('legacy advice needs a unique reference and the exact declared package',()=>{
 const research={
  agent_references:[{id:1,package:'sample'},{id:2,package:'missing'},{id:3,package:'sample'},{id:3,package:'other'}],
  recommendations:[
   {reference:1,action:'Upgrade sample to 2.0'},
   {reference:1,action:'Upgrade sample-extra to 2.0'},
   {reference:2,action:'Install missing'},
   {reference:3,action:'Pin sample'},
   {action:'Check documentation'}
  ],
  rejected_recommendations:[{action:'Previously withheld'}]
 };
 const saved=JSON.stringify(research);
 const result=ui.reviewAdvice(research,[{name:'sample'}]);
 assert.deepEqual(Array.from(result.checks,item=>item.action),['Upgrade sample to 2.0','Check documentation']);
 assert.equal(result.withheld.length,4);
 assert.equal(JSON.stringify(research),saved);
});

test('invalid references remain plain text',()=>{
 assert.equal(ui.referenceURL('broken'),null);
 assert.equal(ui.referenceURL('data:text/plain,example'),null);
 assert.equal(ui.referenceURL('https://example.org/docs').hostname,'example.org');
});
