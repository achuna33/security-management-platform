/**
 * Python「跳转到定义」：Server 门面 `/api/files/python-definition` 的响应形态与前端侧小工具。
 *
 * 与 Go 的 go-definition 同参数（offset 为 utf-8 字节偏移），响应多了 qualifiedName（限定名
 * `Class.method` / `func`），候选带 owner（类链）与行号。此前 .py 文件走的是 Java 启发式
 * `resolveNavigateTarget`——按 Java 类名规则找定义，对 Python 是假成功。
 */
import { get } from './api';

export interface PythonDefinitionCandidate {
  name?: string | null;
  /** 类链（模块级函数为空）；本文件候选没有 file，只有行号 */
  owner?: string | null;
  file?: string | null;
  line?: number | null;
}

export interface PythonDefinitionResponse {
  found?: boolean;
  sameFile?: boolean;
  entryName?: string;
  line?: number;
  symbol?: string;
  kind?: string;
  qualifiedName?: string;
  /** bad-request | worker-unavailable | symbol-not-found | not-found | not-navigable | ambiguous | graph-error */
  reason?: string;
  message?: string;
  candidates?: PythonDefinitionCandidate[];
}

export const isPythonSourcePath = (path: string | null | undefined): boolean =>
  !!path && path.toLowerCase().endsWith('.py');

/** UTF-16 code-unit 偏移 → UTF-8 字节偏移（worker 按 utf-8 字节定位 token，中文注释不漂移） */
export const utf8ByteOffset = (content: string, utf16Offset: number): number =>
  new TextEncoder().encode(content.slice(0, utf16Offset)).length;

export async function fetchPythonDefinition(params: {
  filename: string;
  entryName: string;
  byteOffset: number;
  projectId: string | number;
}): Promise<PythonDefinitionResponse> {
  const query = new URLSearchParams({
    filename: params.filename,
    entryName: params.entryName,
    offset: String(params.byteOffset),
    projectId: String(params.projectId),
  });
  return (await get(`/api/files/python-definition?${query.toString()}`)) as PythonDefinitionResponse;
}

/** 候选的可读列表：`类链.名字（文件:行）`；本文件候选（没有 file）只给行号。 */
export function formatPythonDefinitionCandidates(
  candidates: PythonDefinitionCandidate[] | undefined | null,
  limit = 5
): string {
  return (candidates ?? [])
    .slice(0, Math.max(0, limit))
    .map((item) => {
      const qualified = item.owner ? `${item.owner}.${item.name ?? ''}` : `${item.name ?? ''}`;
      const where = item.file ? `${item.file}${item.line ? `:${item.line}` : ''}` : `本文件${item.line ? ` 第 ${item.line} 行` : ''}`;
      return `${qualified}（${where}）`;
    })
    .join('、');
}

/**
 * 未跳转时给用户的提示：Server 已带可读原因（内建名 / 实例属性类型未知 / 未扫描 …）时原样用；
 * 缺失时按原因给兜底文案，不把「没找到」说成「没有定义」。
 */
export function pythonDefinitionNotice(data: PythonDefinitionResponse, fallback = '未找到该符号的定义'): string {
  if (data.message) return data.message;
  switch (data.reason) {
    case 'worker-unavailable':
      return 'Python 分析 worker 未启用或不可达，暂时无法解析 Python 符号';
    case 'ambiguous':
      return `符号 ${data.symbol ?? ''} 存在多个定义`;
    case 'not-navigable':
      return '该位置不是可跳转的定义（关键字、形参名或类型无法静态确定的属性）';
    case 'graph-error':
      return '调用图查询失败，暂时无法在项目内定位该符号';
    default:
      return fallback;
  }
}
