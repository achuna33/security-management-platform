'use strict';

const fs = require('fs');
const path = require('path');

const PACK_PATH = path.join(__dirname, '..', 'rules', 'node-pp-gadgets-v1.json');
const CANDIDATE = 0.45;

function loadGadgetPack() {
  const raw = fs.readFileSync(PACK_PATH, 'utf8');
  const pack = JSON.parse(raw);
  if (!pack || pack.schemaVersion !== 'node-pp-gadgets-v1' || !Array.isArray(pack.gadgets)) {
    throw new Error('invalid node-pp-gadgets-v1 pack');
  }
  return pack;
}

function matchGadgets(functions, findings) {
  const pack = loadGadgetPack();
  const extra = [];
  for (let i = 0; i < functions.length; i++) {
    const fn = functions[i];
    const text = fn.text || '';
    const polluted = /__proto__|constructor\.prototype|Object\.assign/.test(text);
    if (!polluted) {
      continue;
    }
    for (let g = 0; g < pack.gadgets.length; g++) {
      const gadget = pack.gadgets[g];
      const paths = gadget.paths || [];
      let hit = false;
      for (let p = 0; p < paths.length; p++) {
        if (paths[p] && text.indexOf(paths[p]) >= 0) {
          hit = true;
          break;
        }
      }
      if (!hit) {
        continue;
      }
      extra.push({
        ruleCode: 'js-pp-gadget',
        type: 'PROTOTYPE_POLLUTION',
        severity: 'high',
        file: fn.file,
        line: fn.startLine,
        verdict: 'CANDIDATE',
        confidence: CANDIDATE,
        methodName: fn.logicalId,
        gadgetId: gadget.id,
        pack: pack.schemaVersion,
        trace: [{ file: fn.file, line: fn.startLine, logicalId: fn.logicalId, gadgetId: gadget.id }],
        sanitizers: [],
      });
    }
  }
  for (let i = 0; i < extra.length; i++) {
    if (extra[i].verdict === 'PROVEN') {
      extra[i].verdict = 'CANDIDATE';
      extra[i].confidence = CANDIDATE;
    }
    findings.push(extra[i]);
  }
  return extra;
}

module.exports = {
  PACK_PATH,
  loadGadgetPack,
  matchGadgets,
};
