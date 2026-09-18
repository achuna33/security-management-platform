import { extractCallGraphPaths } from './callGraphPaths.ts';

const multiHop = JSON.stringify({
  relationship: 'php0->php1',
  php0: { properties: { logicalId: 'php:vul/sqli/sqli.php#file-scope' } },
  php1: { properties: { logicalId: 'php:vul/sqli/sqli.php#insert' } },
  mapperCallerGraph: {
    schemaVersion: 'mapper-caller-graph/v1',
    pathCount: 2,
    limit: 8,
    truncated: false,
    chains: [
      {
        relationship: 'php0->php1',
        php0: { properties: { logicalId: 'php:vul/sqli/sqli.php#file-scope' } },
        php1: { properties: { logicalId: 'php:vul/sqli/sqli.php#insert' } },
      },
      {
        relationship: 'php0',
        php0: { properties: { logicalId: 'php:vul/sqli/sqli.php#insert' } },
      },
    ],
  },
});

const fileScope = JSON.stringify({
  relationship: 'php0',
  php0: { properties: { logicalId: 'php:vul/sqli/sqli.php#file-scope' } },
  mapperCallerGraph: {
    chains: [
      {
        relationship: 'php0',
        php0: { properties: { logicalId: 'php:vul/sqli/sqli.php#file-scope' } },
      },
    ],
  },
});

const multi = extractCallGraphPaths(multiHop);
if (multi.length < 1) {
  throw new Error('multi-hop After should yield ≥1 path, got ' + multi.length);
}
const empty = extractCallGraphPaths('');
if (empty.length !== 0) {
  throw new Error('regex empty string should yield [], got ' + empty.length);
}
const one = extractCallGraphPaths(fileScope);
if (one.length !== 1) {
  throw new Error('file-scope php0 should yield 1 path, got ' + one.length);
}
console.log('callGraphPaths.test.mjs ok', { multi: multi.length, empty: empty.length, one: one.length });
