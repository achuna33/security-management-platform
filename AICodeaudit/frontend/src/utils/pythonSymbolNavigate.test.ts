import { describe, expect, it, vi } from 'vitest';

const getMock = vi.fn();
vi.mock('./api', () => ({ get: (...args: unknown[]) => getMock(...args) }));

import {
  fetchPythonDefinition,
  formatPythonDefinitionCandidates,
  isPythonSourcePath,
  pythonDefinitionNotice,
  utf8ByteOffset,
} from './pythonSymbolNavigate';

describe('pythonSymbolNavigate', () => {
  it('按扩展名识别 Python 源文件', () => {
    expect(isPythonSourcePath('proj/app/views.py')).toBe(true);
    expect(isPythonSourcePath('app/Views.PY')).toBe(true);
    expect(isPythonSourcePath('app/views.php')).toBe(false);
    expect(isPythonSourcePath('app/views.pyi')).toBe(false);
    expect(isPythonSourcePath(null)).toBe(false);
    expect(isPythonSourcePath('')).toBe(false);
  });

  it('UTF-16 偏移换算成 UTF-8 字节偏移（中文与 emoji 不漂移）', () => {
    const content = 'def run(raw):\n    s = "订单编号"  # 😀\n';
    const cut = content.indexOf('run') + 1;
    expect(utf8ByteOffset(content, cut)).toBe(new TextEncoder().encode(content.slice(0, cut)).length);
    // 4 个汉字 = 12 字节，1 个 emoji = 4 字节（2 个 code unit）：整串的字节数大于 code unit 数
    expect(utf8ByteOffset(content, content.length)).toBeGreaterThan(content.length);
    const secondLine = content.indexOf('    s =');
    // 第二行开头之前全是 ASCII：字节数 = code unit 数
    expect(utf8ByteOffset(content, secondLine)).toBe(secondLine);
    expect(utf8ByteOffset(content, 0)).toBe(0);
  });

  it('请求参数与 Go 的 go-definition 同构（utf-8 字节偏移）', async () => {
    getMock.mockResolvedValue({ found: true, sameFile: true, line: 15 });
    await expect(
      fetchPythonDefinition({ filename: 'u1', entryName: 'proj/app/views.py', byteOffset: 42, projectId: 7 })
    ).resolves.toEqual({ found: true, sameFile: true, line: 15 });
    const url = getMock.mock.calls[0][0] as string;
    expect(url.startsWith('/api/files/python-definition?')).toBe(true);
    const query = new URLSearchParams(url.slice(url.indexOf('?') + 1));
    expect(query.get('filename')).toBe('u1');
    expect(query.get('entryName')).toBe('proj/app/views.py');
    expect(query.get('offset')).toBe('42');
    expect(query.get('projectId')).toBe('7');
  });

  it('候选列表：类链 + 文件行；本文件候选只给行号；受条数上限约束', () => {
    const text = formatPythonDefinitionCandidates([
      { name: 'save', owner: 'OrderService', file: 'app/services/order.py', line: 31 },
      { name: 'save', owner: 'CartService', file: null, line: 12 },
      { name: 'helper', owner: null, file: 'app/helpers.py', line: null },
    ]);
    expect(text).toBe(
      'OrderService.save（app/services/order.py:31）、CartService.save（本文件 第 12 行）、helper（app/helpers.py）'
    );
    expect(formatPythonDefinitionCandidates([{ name: 'a', line: 1 }, { name: 'b', line: 2 }], 1)).toBe('a（本文件 第 1 行）');
    expect(formatPythonDefinitionCandidates(undefined)).toBe('');
  });

  it('未跳转提示优先用 Server 的可读原因，缺失时按原因兜底', () => {
    expect(pythonDefinitionNotice({ reason: 'not-found', message: '「len」是 Python 内建名' })).toBe('「len」是 Python 内建名');
    expect(pythonDefinitionNotice({ reason: 'worker-unavailable' })).toContain('worker');
    expect(pythonDefinitionNotice({ reason: 'ambiguous', symbol: 'save' })).toBe('符号 save 存在多个定义');
    expect(pythonDefinitionNotice({ reason: 'not-navigable' })).toContain('不是可跳转的定义');
    expect(pythonDefinitionNotice({ reason: 'not-found' }, '未找到')).toBe('未找到');
  });
});
