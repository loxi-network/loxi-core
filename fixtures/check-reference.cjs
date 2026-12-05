// Independent fixed-layout V1 reference for the shared synthetic fixtures.
// Node built-ins only. No Rust implementation or WASM output is used here.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const cat = (...parts) => Buffer.concat(parts);
const u8 = x => Buffer.from([x]);
const u16 = x => { const b = Buffer.alloc(2); b.writeUInt16BE(x); return b; };
const u64 = x => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(x)); return b; };
const id = n => Buffer.alloc(16, n);
const d = n => Buffer.alloc(32, n);
const name = x => { const b = Buffer.from(x, 'utf8'); return cat(u16(b.length), b); };
const list = (...items) => cat(u16(items.length), ...items);
const frame = (tag, body) => cat(Buffer.from('4c4f5849000101','hex'), u16(tag), body);
const hash = (tag, body) => crypto.createHash('sha256').update(frame(tag, body)).digest();

function fixture(domain, operation) {
  const q = x => cat(name(domain), name(x), u16(1));
  const cap = q(operation);
  const schema = q('profile');
  const validity = cat(u64(9000), u64(30000));
  const profileHash = hash(4,cat(schema,d(11),d(12),list(cap)));
  const profileRef = cat(schema,profileHash);
  const quantity = cat(u8(1),u8(1),u64(1000));
  const bounds = list(quantity);
  const slice = cat(id(3),id(4),quantity,list(id(5)));
  const claim = list(slice);
  const key = cat(name(domain),id(1),u8(2),id(6),id(7));
  const execution = cat(u8(1),u8(1),u64(5000));
  const freshness = cat(u64(20000),u64(10000),u64(0));
  const input = cat(d(14),d(15),q('input'),u64(7));
  const requirement = cat(cap,profileRef,list(cap),list(d(13)),bounds,list(input),u8(0),validity,execution);
  const taskHash = hash(16,requirement);
  const offerHash = hash(20,cat(profileRef,list(cap),bounds,validity,u64(1)));
  const announcementHash = hash(18,cat(id(8),id(9),id(10),list(cap),list(profileHash),list(),list(slice)));
  const inventoryHash = hash(39,cat(id(25),id(8),id(3),u64(1),validity,list(slice)));
  const observationHash = hash(19,cat(id(8),id(9),id(10),id(19),id(21),announcementHash,inventoryHash,
    u64(30000),u64(9000),u64(9500),u64(9600),u8(2)));
  const scope = (purpose, audience) => cat(id(1),id(2),u8(2),u8(audience),id(audience === 1 ? 21 : 22),u8(purpose));
  const context = (purpose,audience) => cat(name(domain),scope(purpose,audience),u64(1),validity);
  const policyHash = hash(41,cat(name(domain),id(1),u64(1),list(cap),list(schema),list(cap),list(q('input')),
    list(scope(1,1),scope(2,1),scope(4,1),scope(3,2)),execution,freshness));
  const grantHash = hash(22,cat(context(1,1),id(11),key,taskHash,d(17)));
  const admissionHash = hash(23,cat(context(2,1),key,id(11),grantHash,taskHash,profileRef,list(cap),id(8),id(9),id(10),
    id(19),observationHash,claim,offerHash,policyHash,id(12),u64(18000)));
  const holdHash = hash(31,cat(key,taskHash,id(12),admissionHash,id(8),id(9),id(10),id(19),id(21),claim,d(18),u64(1),u8(2)));
  return [profileHash,taskHash,admissionHash,holdHash].map(b=>b.toString('hex'));
}
const expected = fs.readFileSync(path.join(__dirname,'v1-sha256.txt'),'utf8').trim().split(/\s+/);
const actual = [...fixture('ai','chat'),...fixture('compute','sha256')];
assert.deepEqual(actual, expected, 'V1 semantic digest and binding vectors');
console.log('Independent Node reference: 8 frozen hashes match');
