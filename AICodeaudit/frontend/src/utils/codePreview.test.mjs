import assert from 'node:assert/strict';
import test from 'node:test';
import { detectCodeLanguage, isTextPreviewFile } from './codePreview.ts';

test('JavaScript, TypeScript and C# sources can be previewed with the matching grammar', () => {
  const sources = [
    ['src/server.js', 'javascript'],
    ['src/View.jsx', 'jsx'],
    ['scripts/start.mjs', 'javascript'],
    ['scripts/config.cjs', 'javascript'],
    ['src/service.ts', 'typescript'],
    ['src/View.tsx', 'tsx'],
    ['Controllers/HomeController.cs', 'csharp'],
    ['src\\Views\\APP.TSX', 'tsx'],
  ];
  for (const [path, language] of sources) {
    assert.equal(isTextPreviewFile(path), true, path);
    assert.equal(detectCodeLanguage(path), language, path);
  }
});

test('existing source, configuration and decompiled class previews remain supported', () => {
  for (const [path, language] of [
    ['BOOT-INF/classes/Controller.class', 'java'],
    ['src/Controller.java', 'java'],
    ['src/main.go', 'go'],
    ['src/index.php', 'php'],
    ['views/index.tmpl', 'go'],
    ['project/go.mod', 'go'],
    ['project\\GO.SUM', 'go'],
    ['config/settings.yml', 'yaml'],
    ['config/settings.yaml', 'yaml'],
    ['pom.xml', 'xml'],
    ['application.properties', 'properties'],
    ['package.json', 'json'],
    ['README.md', 'markdown'],
    ['notes.txt', 'plaintext'],
  ]) {
    assert.equal(isTextPreviewFile(path), true, path);
    assert.equal(detectCodeLanguage(path), language, path);
  }
});

test('C and C++ sources can be previewed with the matching grammar', () => {
  for (const [path, language] of [
    ['src/main.c', 'c'],
    ['include/util.h', 'c'],
    ['src/engine.cc', 'cpp'],
    ['src/engine.cpp', 'cpp'],
    ['src\\Widget.CXX', 'cpp'],
    ['include/types.hpp', 'cpp'],
    ['include/wrapper.hh', 'cpp'],
    ['include/detail.hxx', 'cpp'],
  ]) {
    assert.equal(isTextPreviewFile(path), true, path);
    assert.equal(detectCodeLanguage(path), language, path);
  }
});

test('archives, binary files and extension-like directory names are not text previews', () => {
  for (const path of [
    'library.jar', 'image.png', 'program.dll', 'src/app.js.map',
    'README', 'src.js/README', 'script.ts/', 'file.constructor', '',
  ]) {
    assert.equal(isTextPreviewFile(path), false, path);
    assert.equal(detectCodeLanguage(path), 'plaintext', path);
  }
});
