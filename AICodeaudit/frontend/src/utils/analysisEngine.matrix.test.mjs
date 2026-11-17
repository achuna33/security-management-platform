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

// ---- C/C++ 矩阵（与后端 AnalysisEngineLanguageSupport 对齐：cpp 仅 CPP_SAST + AI_MEM）----
assert.match(src, /export const ENGINE_CPP_SAST = 'C\/C\+\+内置引擎'/);
assert.match(src, /export const LANGUAGE_CPP = 'cpp'/);
const cppBlockStart = src.indexOf('LANGUAGE_CPP', src.indexOf('export const getEnginesByLanguage'));
const cppBlockEnd = src.indexOf('];', cppBlockStart);
const cppAfter = src.slice(cppBlockStart, cppBlockEnd);
assert.match(cppAfter, /ENGINE_CPP_SAST/);
assert.match(cppAfter, /ENGINE_AI_MEM/);
assert.doesNotMatch(cppAfter, /ENGINE_JAVA_DEEP/);
assert.doesNotMatch(cppAfter, /ENGINE_INTERNAL/);
assert.doesNotMatch(cppAfter, /ENGINE_CODEQL/);
assert.doesNotMatch(cppAfter, /ENGINE_PYTHON_SAST/);
// 兜底语言列表必须排除新引擎（否则未选语言会默认展示 C/C++ 引擎）
const fallbackStart = src.indexOf('return ENGINE_OPTIONS.filter', src.indexOf('export const getEnginesByLanguage'));
const fallbackEnd = src.indexOf(');', fallbackStart);
const fallback = src.slice(fallbackStart, fallbackEnd);
assert.match(fallback, /item.value !== ENGINE_CPP_SAST/);
console.log('cpp matrix source assertions ok');
