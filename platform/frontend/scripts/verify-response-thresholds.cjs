/* Isolated source-level contract tests. No browser, network or production state. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const root = path.resolve(__dirname, '..', 'src');
const modules = new Map();
function compile(file) {
  const source = fs.readFileSync(file, 'utf8');
  const result = ts.transpileModule(source, { fileName: file, compilerOptions: {target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS,jsx:ts.JsxEmit.ReactJSX}, reportDiagnostics:true });
  assert.deepEqual((result.diagnostics || []).filter(d => d.category === ts.DiagnosticCategory.Error), [], file);
  return result.outputText;
}
function load(rel) {
  const file = path.resolve(root,rel);
  if (modules.has(file)) return modules.get(file).exports;
  const m = {exports:{}};
  modules.set(file,m);
  new Function('require','module','exports',compile(file))(name => {
    assert(name.startsWith('.'), name);
    return load(path.relative(root,path.resolve(path.dirname(file), name+'.ts')));
  },m,m.exports);
  return m.exports;
}
const catalogue=load('data/agentPolicyData.ts');
const engine=load('data/policyEngine.ts');
const adapters=load('api/adapters.ts');
const floors={block_ip:50,lock_account:65,suspend_user_session:65,quarantine_file:65,kill_process:70,reset_password:70,isolate_host:75};
for(const [name,floor] of Object.entries(floors)) assert.equal(catalogue.POLICY_CAPS[name].minRisk,floor);
const doc={version:4,is_default:false,created_at:null,created_by:null,reason:null,authorized_block_targets:['192.0.2.100'],whitelist:[{action:'block_ip',mode:'approval',enabled:true,limits:{default_minutes:30,max_minutes:1440,approver:'soc_analyst',window_minutes:15,min_risk:70}}],blacklist:catalogue.ACTION_CATALOGUE.filter(r=>r.tier===3).map(r=>({action:r.key,required:true,enabled:true})),never_block:[],never_isolate:[]};
const saved=adapters.toResponsePolicy(doc);
const draft=structuredClone(saved);
const e=draft.whitelist[0];e.mode='Automatic';e.limits.minRisk=50;e.limits.defaultMinutes=5;
assert.equal(engine.policyRefusal(draft,saved),null);
const payload=adapters.fromResponsePolicy(draft);
assert.equal(payload.whitelist[0].mode,'automatic');assert.equal(payload.whitelist[0].limits.min_risk,50);
assert.deepEqual(payload.authorized_block_targets,doc.authorized_block_targets);
assert.deepEqual(adapters.toResponsePolicy({...doc,...payload,version:5}).whitelist,draft.whitelist);
assert(engine.listChanges(saved,draft).some(s=>s.includes('minimum risk')));
assert(engine.listChanges(saved,draft).some(s=>s.includes('Automatic')));
for(const bad of [49,50.5,101,NaN]) { e.limits.minRisk=bad;assert(engine.policyRefusal(draft,saved)); }
e.limits.minRisk=50;
e.limits.defaultMinutes=6;assert(engine.policyRefusal(draft,saved));e.limits.defaultMinutes=5;
draft.authorizedBlockTargets=null;assert(engine.policyRefusal(draft,saved));draft.authorizedBlockTargets=doc.authorized_block_targets;
// The editor sends draft modes to the backend for the authoritative decision.
draft.whitelist.push({action:'lock_account',mode:'Automatic',enabled:true,limits:{minRisk:65,approver:'soc_lead',windowMinutes:15}});
assert.equal(engine.policyRefusal(draft), null);
assert.equal(adapters.fromResponsePolicy(draft).whitelist[1].mode, 'automatic');
draft.whitelist[1].mode = 'Needs approval';
assert.equal(adapters.fromResponsePolicy(draft).whitelist[1].mode, 'approval');
for(const file of ['components/PermissionsView.tsx','components/ActionCatalogue.tsx','types/responsePoliciesTypes.ts']) compile(path.join(root,file));
console.log('PASS: frontend threshold validation, modes, scope, serialization, reload, change detection and TS/TSX syntax');
