import { test } from 'node:test';
import assert from 'node:assert/strict';
import { resolveDefectDisplayLocation } from './defectLocation.ts';

const node = (className, name, extra = {}) => ({
  name,
  properties: { className, name, logicalId: `${className}.${name}`, ...extra },
});

// 15541 场景：链尾是共享逻辑 sink（Logger.error，无行号），带 callSiteLine=500
const importUserChain = JSON.stringify({
  relationship: 'a->b->c',
  a: node('com.ruoyi.web.controller.system.SysUserController', 'importData'),
  b: node('com.ruoyi.system.service.impl.SysUserServiceImpl', 'importUser'),
  c: node('org.slf4j.Logger', 'error', { callSiteLine: 500 }),
});

// 无调用点行号的旧数据链：行为应保持回退非 sink 节点
const legacyChain = JSON.stringify({
  relationship: 'a->b->c',
  a: node('com.ruoyi.web.controller.system.SysUserController', 'importData'),
  b: node('com.ruoyi.system.service.impl.SysUserServiceImpl', 'importUser'),
  c: node('org.slf4j.Logger', 'error'),
});

test('sink callSiteLine 合成主位置为「调用方类 + 调用行」', () => {
  const resolved = resolveDefectDisplayLocation({
    className: 'com.ruoyi.web.controller.system.SysUserController',
    methodName: 'importData',
    callGraph: importUserChain,
  });
  assert.equal(resolved.className, 'com.ruoyi.system.service.impl.SysUserServiceImpl');
  assert.equal(resolved.methodName, 'importUser');
  assert.equal(resolved.line, 500);
});

test('无 callSiteLine 的旧数据保持回退链首行为', () => {
  const resolved = resolveDefectDisplayLocation({
    className: 'com.ruoyi.web.controller.system.SysUserController',
    methodName: 'importData',
    callGraph: legacyChain,
  });
  assert.equal(resolved.className, 'com.ruoyi.web.controller.system.SysUserController');
});

test('mapperCallerGraph 多链时带调用点行号的链优先于纯最长链', () => {
  // 长（5 跳）链无 callSiteLine；短（3 跳）链带 callSiteLine=500
  const longBlind = {
    relationship: 'a->b->d->e->c',
    a: node('com.ruoyi.web.SysUserController', 'importData'),
    b: node('com.ruoyi.system.SysUserServiceImpl', 'importUser'),
    d: node('com.ruoyi.common.utils.security.Md5Utils', 'hash'),
    e: node('com.ruoyi.common.utils.security.Md5Utils', 'md5'),
    c: node('org.slf4j.Logger', 'error'),
  };
  const shortLocated = {
    relationship: 'a->b->c',
    a: node('com.ruoyi.web.SysUserController', 'importData'),
    b: node('com.ruoyi.system.SysUserServiceImpl', 'importUser'),
    c: node('org.slf4j.Logger', 'error', { callSiteLine: 500 }),
  };
  const graph = JSON.stringify({
    relationship: longBlind.relationship,
    ...Object.fromEntries(Object.entries(longBlind).filter(([k]) => k !== 'relationship')),
    mapperCallerGraph: { chains: [longBlind, shortLocated] },
  });
  const resolved = resolveDefectDisplayLocation({
    className: 'com.ruoyi.web.SysUserController',
    methodName: 'importData',
    callGraph: graph,
  });
  assert.equal(resolved.line, 500, '应选中带调用点行号的短链');
  assert.equal(resolved.className, 'com.ruoyi.system.SysUserServiceImpl');
});

test('解析结果带上主位置节点的逻辑签名（同名重载靠它区分）', () => {
  const resolved = resolveDefectDisplayLocation({
    className: 'org.example.l',
    methodName: 'b',
    callGraph: JSON.stringify({
      relationship: 'a->b',
      a: node('org.example.l', 'b', { logicalId: 'org.example.l.b(Ljava/lang/String;)Ljava/lang/String;' }),
      b: node('java.lang.Runtime', 'exec', { logicalId: 'java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;' }),
    }),
  });
  assert.equal(resolved.className, 'org.example.l');
  assert.equal(resolved.methodName, 'b');
  assert.equal(resolved.logicalId, 'org.example.l.b(Ljava/lang/String;)Ljava/lang/String;');
  // 没有调用图时没有逻辑签名
  assert.equal(resolveDefectDisplayLocation({ className: 'org.example.l', methodName: 'b' }).logicalId, undefined);
});
