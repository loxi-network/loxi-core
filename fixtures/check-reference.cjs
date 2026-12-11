// Independent current fixed-layout reference. Node built-ins only; no Rust or WASM.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const cat = (...parts) => Buffer.concat(parts);
const u8 = x => Buffer.from([x]);
const u16 = x => { const b=Buffer.alloc(2); b.writeUInt16BE(x); return b; };
const u32 = x => { const b=Buffer.alloc(4); b.writeUInt32BE(x); return b; };
const u64 = x => { const b=Buffer.alloc(8); b.writeBigUInt64BE(BigInt(x)); return b; };
const id = n => Buffer.alloc(16,n);
const d = n => Buffer.alloc(32,n);
const name = x => {const b=Buffer.from(x,'utf8'); return cat(u16(b.length),b);};
const qualified = (domain,n) => cat(name(domain),name(n),u16(1));
const list = (...items) => cat(u16(items.length),...items);
const none = u8(0);
const some = x => cat(u8(1),x);
const frame = (tag,body) => cat(Buffer.from('4c4f5849000301','hex'),u16(tag),body);
const sha = bytes => crypto.createHash('sha256').update(bytes).digest();
const hash = (tag,body) => sha(frame(tag,body));
const valid = (from=9000,to=30000) => cat(u64(from),u64(to));
const signature = list(...Array.from({length:64},()=>u8(0)));
const keyScope = (purpose,audience) => cat(id(1),id(2),u8(2),u8(audience),id(audience===1?21:22),u8(purpose));

function fixture(domain,operation) {
  const q = n => qualified(domain,n);
  const op=q(operation), schema=q('profile'), host=id(3), pool=id(4), worker=id(8), grid=id(21), executor=id(27),
    epoch=id(9), report=id(10), connection=id(19), rev=u64(1), nonce=d(56);
  const alias = (i,k) => cat(id(i),u8(k),pool,u8(k));
  const topology=cat(host,rev,list(cat(pool,u8(2),list(u8(1),u8(2)))),list(alias(5,1),alias(6,2),alias(7,1)));
  const topo=hash(50,topology);
  const quantity=(k,unit,v)=>cat(u8(k),u8(unit),u64(v));
  const claim=cat(host,topo,list(cat(pool,list(quantity(1,1,1000),quantity(2,2,4096)))));
  const axisBudget=(k,v)=>cat(u8(k),u8(1),u8(0),u64(v));
  const budget=cat(host,topo,list(cat(pool,list(axisBudget(1,4000),axisBudget(2,16384)))));
  const ledger=cat(host,topo,list());
  const known=v=>cat(u8(1),u8(0),u64(v),some(d(60)));
  const unknown=cat(u8(2),u8(1),u64(0),none);
  const axisEvidence=(k,v)=>cat(u8(k),known(v),unknown,known(v),known(v),known(v));
  const evidence=list(cat(pool,list(axisEvidence(1,4000),axisEvidence(2,16384))));
  const axisRemaining=(k,v)=>cat(u8(k),u64(0),u8(1),u8(0),u64(v));
  const remaining=list(cat(pool,u8(2),u16(0),u8(3),list(axisRemaining(1,4000),axisRemaining(2,16384))));
  const inventory=cat(id(25),worker,host,rev,valid(),topology);
  const inputSchema=cat(q('input'),d(13),u64(128)), outputSchema=cat(q('output'),d(14),u64(128));
  const target=(access,s,def,scope)=>cat(id(22),u8(access),q(s),d(def),d(scope));
  const readTarget=hash(74,target(1,'input',13,54)), stageTarget=hash(74,target(2,'output',14,55));
  const permissions=list(cat(u8(5),readTarget,u64(64)),cat(u8(6),stageTarget,u64(64)));
  const guarantees=list(...Array.from({length:7},(_,i)=>cat(u8(i+1),d(80+i))));
  const guaranteeEvidence=list(...Array.from({length:7},(_,i)=>cat(u8(i+1),d(80+i),d(61),valid())));
  const runtime=cat(qualified('runtime','test'),d(40),d(41),name('test'),name('test'),qualified('runtime','abi'),name('test'));
  const bounds=list(cat(u8(1),u8(1),u64(500),u64(2000)),cat(u8(2),u8(2),u64(1024),u64(8192)));
  const artifact=(kind,content,bytes,descriptor,identity,provenance)=>cat(u8(kind),d(content),u64(bytes),d(descriptor),q(identity),d(provenance));
  const manifest=cat(q('module'),op,schema,artifact(1,11,10,12,'artifact',39),name('run'),
    list(cat(artifact(6,42,4,43,'dependency',44),list())),list(u16(0)),runtime,list(inputSchema),none,outputSchema,bounds,permissions,guarantees,q('verify'),d(45));
  const manifestDigest=hash(54,manifest);
  const profile=cat(schema,d(11),d(12),list(op),op,manifestDigest,runtime,bounds,permissions,guarantees);
  const profileDigest=hash(4,profile), profileRef=cat(schema,profileDigest);
  const duration=cat(some(u64(1800)),some(u64(2000))), continuation=u8(1);
  const durationAcceptance=cat(none,u8(1),none,u8(1));
  const modes=list(u8(1),u8(2));
  const provider=cat(host,id(25),rev,d(33),list(cat(op,q('module'),profileRef,executor,bounds,permissions,list(),durationAcceptance,modes)));
  const nodePolicy=hash(75,provider);
  const snapshot=cat(host,worker,grid,rev,epoch,report,connection,rev,rev,topo,rev,nodePolicy,
    u64(9000),u64(9100),u64(14000),u32(4900),budget,evidence,ledger,hash(53,ledger),list(),remaining);
  const exec=cat(host,executor,rev,runtime,bounds,permissions,guaranteeEvidence,list(u8(1),u8(2)),nodePolicy,valid());
  const execDigest=hash(55,exec);
  const provision=cat(host,executor,execDigest,profileRef,manifestDigest,list(cat(d(11),u8(2),d(50),id(15)),cat(d(42),u8(2),d(51),id(16))),valid());
  const key=cat(name(domain),id(1),u8(2),id(6),id(7));
  const execution=cat(u8(1),u8(1),duration,continuation);
  const executionAcceptance=cat(u8(1),u8(1),durationAcceptance,modes);
  const freshness=cat(u64(20000),u64(10000),u64(0));
  const payload=cat(d(16),d(17),q('input'),d(13),u64(7));
  const resultTarget=target(3,'output',14,57);
  const requirement=cat(op,profileRef,list(op),bounds,list(payload),none,some(resultTarget),valid(),execution);
  const semantic=hash(16,requirement);
  const policy=cat(name(domain),id(1),rev,list(op),list(schema),list(profileDigest),list(op),list(q('input'),q('output')),
    list(keyScope(1,1),keyScope(2,1),keyScope(4,1),keyScope(3,2),keyScope(5,2),keyScope(6,2)),executionAcceptance,freshness);
  const policyDigest=hash(41,policy);
  const authorization=cat(id(24),grid,rev,host,worker,executor,profileRef,op,manifestDigest,execDigest,hash(56,provision),hash(39,inventory),topo,rev,rev,nodePolicy,
    policyDigest,list(cat(u8(1),pool),cat(u8(2),pool)),bounds,some(cat(u8(5),d(84))),valid());
  const challenge=cat(grid,rev,host,worker,connection,nonce,rev,valid());
  const announcement=cat(host,worker,grid,rev,epoch,report,connection,rev,hash(39,inventory),topo,rev,nodePolicy,
    list(cat(executor,execDigest)),hash(58,snapshot));
  const nodeReport=cat(hash(59,challenge),host,worker,grid,rev,epoch,report,connection,rev,rev,hash(18,announcement),hash(58,snapshot),u64(9200));
  const observation=cat(host,worker,grid,rev,epoch,report,connection,rev,rev,hash(60,nodeReport),hash(18,announcement),hash(39,inventory),hash(58,snapshot),
    u64(30000),u64(14000),u64(9200),u64(9500),u64(9600),u8(2));
  const placement=cat(grid,rev,host,worker,executor,epoch,report,connection,rev,rev,hash(39,inventory),topo,hash(58,snapshot),rev,rev,nodePolicy,
    hash(18,announcement),hash(60,nodeReport),hash(19,observation),execDigest,manifestDigest,hash(56,provision),hash(57,authorization),hash(53,ledger),hash(12,claim));
  const offer=cat(profileRef,op,duration,continuation,list(op),bounds,placement,valid(),rev);
  const context=(purpose,audience,validity=valid())=>cat(name(domain),keyScope(purpose,audience),rev,validity);
  const grant=cat(context(1,1),id(11),key,semantic,d(18));
  const admission=cat(context(2,1),key,id(11),hash(22,grant),semantic,profileRef,op,duration,continuation,list(op),placement,claim,hash(20,offer),policyDigest,id(12),id(28),rev,u64(13000));
  const admissionDigest=hash(23,admission);
  const hold=cat(key,semantic,id(11),profileRef,id(12),id(28),rev,admissionDigest,placement,claim,d(19));
  const correlation=cat(key,semantic,id(11),profileRef,id(12),id(28),rev,admissionDigest,hash(31,hold),placement,hash(12,claim),d(19));
  const confirm=cat(correlation,rev,u64(13000));
  const confirmation=cat(correlation,hash(61,confirm),rev,u64(2),u8(1),u64(10020),d(70),none);
  const intent=cat(correlation,hash(62,confirmation),u64(2),u64(13000),u64(10030),some(u64(2000)));
  const start=cat(correlation,hash(62,confirmation),hash(32,intent),u64(13000),some(u64(2000)));
  const ctlContext=cat(u8(7),id(24),id(26),u8(2),grid,rev,host,id(21),id(23),d(73),valid(10030,13000));
  const message=cat(ctlContext,start), messageFrame=frame(70,message);
  const signedStart=cat(message,signature);
  const signing=cat(Buffer.from('LOXI-GRID-CONTROL\0\x03','binary'),u8(7),grid,rev,u32(messageFrame.length),messageFrame);
  const barrier=cat(correlation,hash(62,confirmation),hash(32,intent),hash(71,signedStart),hash(15,execution),u64(10040),some(u64(12040)),u64(3),d(75));
  const barrierContext=cat(u8(14),id(24),id(26),u8(2),grid,rev,host,id(23),id(21),d(74),valid(10040,14000));
  const signedBarrier=cat(barrierContext,barrier,signature), startEvidence=hash(71,signedBarrier);
  const ticket=(purpose,access,target,payload,phase=3)=>cat(context(purpose,2,phase===1?valid(10030,13000):phase===2?valid(10040,12040):valid(10050,12040)),id(20),correlation,hash(62,confirmation),
    hash(32,intent),phase===1?none:some(startEvidence),u8(phase),some(u64(2000)),u8(access),target,u64(64),payload);
  const stagePayload=cat(d(71),d(72),q('output'),d(14),u64(8));
  const resultCommit=cat(context(6,2,valid(10050,12040)),id(25),correlation,hash(62,confirmation),hash(32,intent),startEvidence,hash(74,resultTarget),stagePayload,d(76));
  const recovery=cat(context(4,1,valid(15000,17000)),correlation,none,none,none,d(19));
  const signedRecovery=cat(recovery,signature);
  const fence=cat(correlation,hash(61,confirm),hash(29,signedRecovery));
  const confirmDigest=hash(62,confirmation), intentDigest=hash(32,intent);
  const activeRecovery=cat(context(4,1,valid(15000,17000)),correlation,some(confirmDigest),some(intentDigest),some(startEvidence),d(19),signature);
  const ack=cat(correlation,confirmDigest,intentDigest,some(startEvidence),u8(1),u8(2),d(20),some(d(21)),u64(4),u64(12100));
  const ackContext=cat(u8(9),id(24),id(26),u8(2),grid,rev,host,id(23),id(21),d(33),valid(12100,14000));
  const ackSigned=cat(ackContext,ack,signature);
  const receipt=cat(correlation,some(confirmDigest),some(intentDigest),some(startEvidence),id(23),hash(71,ackSigned),d(20),u8(2),u64(4),u64(12101));
  const recovered=cat(correlation,confirmDigest,some(intentDigest),some(startEvidence),hash(29,activeRecovery),d(19),u8(3),d(22),u64(4),u64(15100));
  const noEffect=cat(correlation,some(confirmDigest),none,some(intentDigest),some(startEvidence),u8(4),d(24),u64(4),u64(15100));
  return [frame(50,topology),frame(12,claim),frame(54,manifest),frame(4,profile),frame(16,requirement),frame(58,snapshot),frame(57,authorization),
    frame(20,offer),frame(23,admission),frame(31,hold),frame(61,confirm),frame(62,confirmation),frame(32,intent),
    frame(24,ticket(3,1,readTarget,payload)),frame(24,ticket(5,2,stageTarget,stagePayload)),frame(29,signedRecovery),frame(73,fence),
    messageFrame,signing,frame(71,signedStart),frame(75,provider),frame(76,barrier),frame(71,signedBarrier),frame(78,cat(resultCommit,signature)),frame(15,execution),frame(41,policy),frame(24,ticket(3,1,readTarget,payload,1)),frame(24,ticket(3,1,readTarget,payload,2)),frame(77,resultCommit),frame(29,activeRecovery),frame(34,ack),frame(35,recovered),frame(36,noEffect),frame(37,receipt)];
}
const frames=[...fixture('ai','chat'),...fixture('compute','sha256')];
const bytes=frames.map(b=>b.toString('hex')), hashes=frames.map(b=>sha(b).toString('hex'));
const bytesPath=path.join(__dirname,'contract-bytes.txt'), hashPath=path.join(__dirname,'v1-sha256.txt');
if(process.argv.includes('--write-goldens')) {
  fs.writeFileSync(bytesPath,bytes.join('\n')+'\n');
  fs.writeFileSync(hashPath,hashes.join('\n')+'\n');
}
assert.deepEqual(fs.readFileSync(bytesPath,'utf8').trim().split(/\s+/),bytes,'Current independent exact bytes');
assert.deepEqual(fs.readFileSync(hashPath,'utf8').trim().split(/\s+/),hashes,'Current independent SHA-256');
console.log('Independent Node reference: '+frames.length+' exact frames/signing bytes and SHA-256 match');
