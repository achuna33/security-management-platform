'use strict';

const fs = require('fs');
const path = require('path');
const { analyzeProject } = require('./pipeline');

async function runCli(argv) {
  const args = parseArgs(argv);
  if (args.serve) {
    const { startServer } = require('./server');
    await startServer(args.port || 18089, args.token);
    await new Promise(() => { /* serve until signal */ });
    return 0;
  }
  if (!args.project || !args.output) {
    process.stderr.write('usage: node-analyze --project <dir|zip> --output <facts.json> [--framework auto]\n');
    return 2;
  }
  try {
    const facts = analyzeProject(args.project, {
      framework: args.framework || 'auto',
      enabledRules: args.enabledRules,
      disabledRules: args.disabledRules,
      changedFiles: args.changedFiles,
      maxCallDepth: args.maxCallDepth,
      candidateSinkMethods: args.candidateSinks,
    });
    fs.mkdirSync(path.dirname(path.resolve(args.output)), { recursive: true });
    fs.writeFileSync(args.output, JSON.stringify(facts, null, 2));
    return 0;
  } catch (e) {
    process.stderr.write(String(e && e.message ? e.message : e) + '\n');
    return e && e.exitCode ? e.exitCode : 1;
  }
}

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--project') out.project = argv[++i];
    else if (a === '--output') out.output = argv[++i];
    else if (a === '--framework') out.framework = argv[++i];
    else if (a === '--serve') out.serve = true;
    else if (a === '--port') out.port = Number(argv[++i]);
    else if (a === '--token') out.token = argv[++i];
    else if (a === '--enabled-rules') out.enabledRules = String(argv[++i] || '').split(',').filter(Boolean);
    else if (a === '--disabled-rules') out.disabledRules = String(argv[++i] || '').split(',').filter(Boolean);
    else if (a === '--changed-files') out.changedFiles = String(argv[++i] || '').split(',').filter(Boolean);
    else if (a === '--max-call-depth') out.maxCallDepth = Number(argv[++i]);
    else if (a === '--candidate-sinks') out.candidateSinks = String(argv[++i] || '').split(',').filter(Boolean);
  }
  return out;
}

module.exports = { runCli, parseArgs };
