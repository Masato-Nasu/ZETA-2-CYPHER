import {test} from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';
const app=readFileSync(new URL('../app.v0.7.0.js',import.meta.url),'utf8');
const fragment=(a,b)=>{const start=app.indexOf(a),end=app.indexOf(b,start+1);assert.ok(start>=0&&end>start);return app.slice(start,end);};
test('legacy and current packets accepted, abnormal work factors rejected',()=>{
 const ctx={MAX_PACKAGE_CHARS:256*1024,MAX_KDF_ITERATIONS:1000000,DEFAULT_ITERATIONS_V6:250000};
 vm.createContext(ctx);
 vm.runInContext(fragment('function validateIterations','const TAG_BYTES')+fragment('function parsePackage','async function makeTagV7'),ctx);
 const make=(n,version=6)=>JSON.stringify({type:'ZETA2',version,salt:'fixture',data:'fixture',n});
 assert.equal(ctx.parsePackage(make(250000)).iterations,250000);
 assert.equal(ctx.parsePackage(make(320000,7)).iterations,320000);
 assert.equal(ctx.parsePackage(make(undefined,7)).iterations,250000);
 for(const n of [-1,1.5,1000001,4294967295,'Infinity','bad'])assert.throws(()=>ctx.parsePackage(make(n)),/反復回数/);
 assert.throws(()=>ctx.parsePackage(' '.repeat(256*1024+1)),/上限/);
 assert.throws(()=>ctx.parsePackage('null'),/正しく/);
});
test('no cross-app worker or cache deletion, bounded imports',()=>{
 new vm.Script(app);
 assert.doesNotMatch(app,/getRegistrations\(|caches\.delete\(/);
 assert.match(app,/file.size>MAX_PACKAGE_CHARS/);
 assert.match(app,/dataBytes.length>MAX_MESSAGE_BYTES\+32/);
 assert.match(app,/iterations=validateIterations\(iterations\)/);
});
