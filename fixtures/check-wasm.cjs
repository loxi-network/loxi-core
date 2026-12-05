const fs = require('node:fs');
const assert = require('node:assert/strict');
const path = require('node:path');
(async () => {
  const root = path.resolve(__dirname, '..');
  const expected = fs.readFileSync(path.join(__dirname, 'v1-sha256.txt'), 'utf8').trim().split(/\s+/);
  const wasm = fs.readFileSync(path.join(root, 'target/wasm32-unknown-unknown/debug/examples/wasm_fixture.wasm'));
  const {instance} = await WebAssembly.instantiate(wasm, {});
  const actual = Array.from({length: 8}, (_, i) =>
    Array.from({length: 8}, (_, j) => (instance.exports.fixture_word(i*8+j) >>> 0).toString(16).padStart(8,'0')).join(''));
  assert.deepEqual(actual, expected);
  assert.equal(instance.exports.negative_fixture_count(), 16);
  for (let i = 0; i < 16; i++) {
    assert.equal(instance.exports.negative_fixture(i), 1, 'negative canon case ' + i);
  }
  console.log('WASM runtime: 8 frozen hashes match (2 domains, profile/requirement/admission/hold)');
  console.log('WASM runtime: 16 negative canon cases rejected with expected error (2 domains)');
})().catch(e => { console.error(e); process.exitCode = 1; });
