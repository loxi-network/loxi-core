const fs=require('node:fs');
const assert=require('node:assert/strict');
const path=require('node:path');
(async()=>{
  const root=path.resolve(__dirname,'..');
  const expected=fs.readFileSync(path.join(__dirname,'v1-sha256.txt'),'utf8').trim().split(/\s+/);
  const bytes=fs.readFileSync(path.join(__dirname,'contract-bytes.txt'),'utf8').trim().split(/\s+/);
  const wasm=fs.readFileSync(path.join(process.env.CARGO_TARGET_DIR||path.join(root,'target'),'wasm32-unknown-unknown/debug/examples/wasm_fixture.wasm'));
  const {instance}=await WebAssembly.instantiate(wasm,{});
  const e=instance.exports;
  assert.equal(e.fixture_count(),expected.length);
  assert.equal(bytes.length,expected.length);
  for(let i=0;i<expected.length;i++){
    const actual=Array.from({length:8},(_,j)=>(e.fixture_word(i*8+j)>>>0).toString(16).padStart(8,'0')).join('');
    assert.equal(actual,expected[i],'hash '+i);
    const len=e.fixture_len(i);
    assert.equal(len,bytes[i].length/2,'length '+i);
    const b=Buffer.alloc(len);
    for(let j=0;j<len;j++)b[j]=e.fixture_byte(i,j);
    assert.equal(b.toString('hex'),bytes[i],'exact bytes '+i);
  }
  assert.equal(e.negative_fixture_count(),16);
  for(let i=0;i<16;i++)assert.equal(e.negative_fixture(i),1,'negative canon case '+i);
  console.log('WASM runtime: '+expected.length+' exact vectors and SHA-256; 16 negative canon cases passed');
})().catch(e=>{console.error(e);process.exitCode=1;});
