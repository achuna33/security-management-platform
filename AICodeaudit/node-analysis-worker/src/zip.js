'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');

const MAX_ENTRIES = 50000;
const MAX_TOTAL_BYTES = 1073741824;

function isSafeEntryName(name) {
  if (!name || typeof name !== 'string') {
    return false;
  }
  const raw = name.replace(/\\/g, '/');
  if (/^[A-Za-z]:/.test(name) || name.startsWith('\\') || name.indexOf('\\') >= 0) {
    return false;
  }
  if (raw.startsWith('/')) {
    return false;
  }
  const parts = raw.split('/');
  for (let i = 0; i < parts.length; i++) {
    if (parts[i] === '..') {
      return false;
    }
  }
  return true;
}

function isZip(filePath) {
  return /\.zip$/i.test(filePath) && fs.existsSync(filePath) && fs.statSync(filePath).isFile();
}

function extractIfArchive(filePath) {
  if (!isZip(filePath)) {
    return null;
  }
  const buf = fs.readFileSync(filePath);
  const target = fs.mkdtempSync(path.join(os.tmpdir(), 'node-worker-artifact-'));
  let offset = 0;
  let n = 0;
  let total = 0;
  while (offset + 30 <= buf.length) {
    const sig = buf.readUInt32LE(offset);
    if (sig === 0x02014b50 || sig === 0x06054b50) {
      break;
    }
    if (sig !== 0x04034b50) {
      break;
    }
    const flags = buf.readUInt16LE(offset + 6);
    const method = buf.readUInt16LE(offset + 8);
    let compSize = buf.readUInt32LE(offset + 18);
    const nameLen = buf.readUInt16LE(offset + 26);
    const extraLen = buf.readUInt16LE(offset + 28);
    const name = buf.slice(offset + 30, offset + 30 + nameLen).toString('utf8');
    let dataStart = offset + 30 + nameLen + extraLen;
    if (flags & 0x8) {
      throw new Error('zip data descriptor not supported');
    }
    n++;
    if (n > MAX_ENTRIES) {
      throw new Error('too many zip entries');
    }
    const data = buf.slice(dataStart, dataStart + compSize);
    offset = dataStart + compSize;
    if (!name || name.endsWith('/')) {
      continue;
    }
    if (name.indexOf('__MACOSX/') === 0 || !isSafeEntryName(name)) {
      continue;
    }
    const dest = path.normalize(path.join(target, name.replace(/\\/g, '/')));
    const rootNorm = path.normalize(target) + path.sep;
    if (dest !== path.normalize(target) && !dest.startsWith(rootNorm)) {
      continue;
    }
    let out;
    if (method === 0) {
      out = data;
    } else if (method === 8) {
      out = zlib.inflateRawSync(data);
    } else {
      continue;
    }
    total += out.length;
    if (total > MAX_TOTAL_BYTES) {
      throw new Error('zip too large');
    }
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, out);
  }
  return peelWrapper(target);
}

function peelWrapper(root) {
  const names = fs.readdirSync(root).filter((n) => n !== '__MACOSX' && n !== '.DS_Store');
  if (names.length === 1) {
    const inner = path.join(root, names[0]);
    if (fs.existsSync(inner) && fs.statSync(inner).isDirectory()) {
      return inner;
    }
  }
  return root;
}

module.exports = {
  isSafeEntryName,
  isZip,
  extractIfArchive,
  peelWrapper,
  MAX_ENTRIES,
  MAX_TOTAL_BYTES,
};
