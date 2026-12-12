// JSON file store — lean solo-ops, no DB. Append-only audit.
const fs = require('fs');
const path = require('path');
function dataDir(){ return process.env.DATA_DIR || path.join(__dirname,'..','data'); }
function ensure(){ fs.mkdirSync(dataDir(), {recursive:true}); }
function file(name){ ensure(); return path.join(dataDir(), name); }
function readJson(name, fallback){ try{ const p=file(name); if(!fs.existsSync(p)) return fallback; return JSON.parse(fs.readFileSync(p,'utf8')); }catch{ return fallback; } }
function writeJson(name, obj){ fs.writeFileSync(file(name), JSON.stringify(obj,null,2)); return obj; }
function appendAudit(entry){ ensure(); const line = JSON.stringify({ts:new Date().toISOString(), ...entry})+'\n'; fs.appendFileSync(file('audit.jsonl'), line); }
module.exports = { dataDir, readJson, writeJson, appendAudit };
