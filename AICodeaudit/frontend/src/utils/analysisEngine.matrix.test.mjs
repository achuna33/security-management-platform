/**
 * Drives the shipped analysisEngine.ts matrix via source assertions executed by Node.
 * Keep in sync with backend CsharpFrontendMatrixSourceTest.
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'analysisEngine.ts'), 'utf8');
assert.match(src, /export const ENGINE_CSHARP_SAST = 'C#内置引擎'/);
assert.match(src, /export const LANGUAGE_CSHARP = 'csharp'/);
const fn = src.indexOf('export const getEnginesByLanguage');
assert.ok(fn > 0);
const blockStart = src.indexOf('LANGUAGE_CSHARP', fn);
const blockEnd = src.indexOf('];', blockStart);
const after = src.slice(blockStart, blockEnd);
assert.match(after, /ENGINE_CSHARP_SAST/);
assert.match(after, /ENGINE_AI_MEM/);
assert.doesNotMatch(after, /ENGINE_JAVA_DEEP/);
assert.doesNotMatch(after, /ENGINE_INTERNAL/);
assert.doesNotMatch(after, /ENGINE_CODEQL/);
console.log('csharp matrix source assertions ok');
