import { describe, expect, it } from 'vitest';
import { readAiAuditLastSelection, serializeAiAuditLastSelection } from './aiAuditLastSelection';

/** 工作台「记住上次选的系统/项目」（2026-12-17 整改 B4）：只认结构完整的记录 */
describe('aiAuditLastSelection', () => {
  it('往返一致；只选了系统（项目为空串）也有效', () => {
    const both = { systemId: '9', projectId: '64' };
    expect(readAiAuditLastSelection(serializeAiAuditLastSelection(both))).toEqual(both);
    expect(readAiAuditLastSelection(serializeAiAuditLastSelection({ systemId: '9', projectId: '' })))
      .toEqual({ systemId: '9', projectId: '' });
  });

  it('坏数据一律忽略：非 JSON、缺字段、字段类型不对', () => {
    expect(readAiAuditLastSelection(null)).toBeNull();
    expect(readAiAuditLastSelection('不是 JSON')).toBeNull();
    expect(readAiAuditLastSelection(JSON.stringify({ systemId: '9' }))).toBeNull();
    expect(readAiAuditLastSelection(JSON.stringify({ systemId: 9, projectId: '64' }))).toBeNull();
    expect(readAiAuditLastSelection(JSON.stringify([9, 64]))).toBeNull();
    expect(readAiAuditLastSelection(JSON.stringify({ systemId: '', projectId: '' }))).toBeNull();
  });
});
