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

// M3/TODO-098：中央目录驱动的解压。此前按「本地头顺序遍历」实现，流式写入的 zip
// （本地头 bit3=1，compSize 落在数据后的 data descriptor）直接不支持——buildadmin
// 制品即该形态，polyglot fan-out 到 NODE_SAST 后必现解压失败。中央目录的尺寸恒准确
// （写入端收尾时写入），数据描述符被自然跳过；Zip64（0xFFFFFFFF 标记）明确报错不误读。
function findEocdOffset(buf) {
  const min = Math.max(0, buf.length - 22 - 65535);
  for (let i = buf.length - 22; i >= min; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      return i;
    }
  }
  return -1;
}

function extractIfArchive(filePath) {
  if (!isZip(filePath)) {
    return null;
  }
  const buf = fs.readFileSync(filePath);
  const target = fs.mkdtempSync(path.join(os.tmpdir(), 'node-worker-artifact-'));
  const eocd = findEocdOffset(buf);
  if (eocd < 0) {
    throw new Error('zip end-of-central-directory not found');
  }
  const entryCount = buf.readUInt16LE(eocd + 10);
  let cdOffset = buf.readUInt32LE(eocd + 16);
  if (cdOffset === 0xFFFFFFFF || entryCount === 0xFFFF) {
    throw new Error('zip64 not supported');
  }
  let offset = cdOffset;
  let n = 0;
  let total = 0;
  for (let i = 0; i < entryCount; i++) {
    if (offset + 46 > buf.length || buf.readUInt32LE(offset) !== 0x02014b50) {
      break;
    }
    const method = buf.readUInt16LE(offset + 10);
    const compSize = buf.readUInt32LE(offset + 20);
    const nameLen = buf.readUInt16LE(offset + 28);
    const extraLen = buf.readUInt16LE(offset + 30);
    const commentLen = buf.readUInt16LE(offset + 32);
    const localOffset = buf.readUInt32LE(offset + 42);
    const name = buf.slice(offset + 46, offset + 46 + nameLen).toString('utf8');
    offset += 46 + nameLen + extraLen + commentLen;
    n++;
    if (n > MAX_ENTRIES) {
      throw new Error('too many zip entries');
    }
    if (!name || name.endsWith('/')) {
      continue;
    }
    if (name.indexOf('__MACOSX/') === 0 || !isSafeEntryName(name)) {
      continue;
    }
    if (localOffset === 0xFFFFFFFF) {
      throw new Error('zip64 not supported');
    }
    // 本地头只用于定位数据起点（名称/extra 长度可能与中央目录不同）
    if (localOffset + 30 > buf.length || buf.readUInt32LE(localOffset) !== 0x04034b50) {
      continue;
    }
    const lNameLen = buf.readUInt16LE(localOffset + 26);
    const lExtraLen = buf.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + lNameLen + lExtraLen;
    const data = buf.slice(dataStart, dataStart + compSize);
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
