/** Passive HTTP request displays from AI packets or explicit route evidence. No request is sent. */
export interface HttpRouteEvidence {
  routeUri?: string | null;
  routeHttpMethod?: string | string[] | null;
  entryLogicalId?: string | null;
  routeFramework?: string | null;
  /** 入口清单路由事实（后端查询期解析，routeSource='entry-inventory'）；区别于引擎可达链。 */
  routeSource?: string | null;
}

export interface HttpRequestRecord {
  id: string | number;
  vulnNo?: string | null;
  entryReach?: HttpRouteEvidence[] | null;
  /** 入口清单路由事实：引擎没有产出 entryReach 时由后端按「文件+方法 / 调用图链首类+方法」解析。 */
  routeEvidence?: HttpRouteEvidence[] | null;
  callGraph?: string | null;
  httpRequests?: Array<Record<string, unknown>> | null;
  /** 请求包可得性状态码（后端 HttpRequestStatusCodes）；旧后端 / 未下发时缺省。 */
  httpRequestStatus?: string | null;
  /** 仅「是否已带全文」判定用：有全文的行不再拉审计详情。 */
  aiAuditResult?: string | null;
}

/** 请求包来源（后端逐包标注）：巡检深审 / 跨流合并来源行；对话审计与扫描期证据包不带 origin。 */
export type HttpRequestOrigin = 'patrol-deep' | 'merged-secondary';

export interface HttpRequestTemplate {
  id: string;
  label: string;
  requestText: string;
  method: string;
  path: string;
  source: 'ai-packet' | 'route-evidence';
  missingFields: string[];
  entryLogicalId?: string;
  /** AVUL-SAST-00022004 整改：后端派生时校验请求行与入口清单权威路由不符的兜底标记。 */
  entryMismatch?: boolean;
  expectedEntryRoute?: string;
  /** 参数级校准：路径已对但参数名与入口形参（V2 参数事实）完全不相交。 */
  paramMismatch?: boolean;
  expectedParams?: string;
  /** 一号多路径口径：POC 来源路径（vulnerability_audit_paths.id）； undefined=漏洞级顶层 poc。 */
  pathId?: number;
  /** 来源路径键（与侧栏路径选择/路径级审计同构）——面板据此联动自动选包。 */
  pathKey?: string;
  /** 组会话派生桩沿代表路径补收的 POC——报文对应代表路径的入口，非本行路径。 */
  derivedFromRepresentative?: boolean;
  /** 请求包来源；缺省为对话审计 / 扫描期证据包。 */
  origin?: HttpRequestOrigin;
  /** 平台补全了哪些形态（version / host / crlf）；缺省=原样。 */
  normalized?: string[];
  /** origin=merged-secondary 时的来源漏洞行 id。 */
  sourceVulnerabilityId?: number;
  /** origin=patrol-deep 时的巡检结果行 id。 */
  patrolResultId?: number;
}

/**
 * 请求包可得性状态说明（与后端 HttpRequestStatusCodes 一一对应，新增取值须同步）。
 * 只在「没有请求包」时展示；有路由事实时另附一句模板来源说明。
 */
export const HTTP_REQUEST_STATUS_NOTES: Record<string, string> = {
  ABSENT_ONE_STAGE: '入口巡检一审确认为漏洞；一审不采集请求包，该入口没有深审结果。',
  ABSENT_DEEP_FAILED: '深审执行失败，没有产出请求包。',
  ABSENT_DEEP_NOT_BYPASSABLE: '一审确认为漏洞，但深审结论为「不可绕过」，没有产出请求包；两个结论相左，建议人工复核。',
  ABSENT_DEEP_NEEDS_REVIEW: '深审未确认可绕过（降为待复核），没有产出请求包。',
  ABSENT_POC_MISSING: '深审已确认，但结果里没有可用的请求包。',
  ABSENT_SCOPE_AUDIT: '范围审计确认为漏洞；该审计通道不产出请求包。',
  ABSENT_MODEL_EMPTY: '对话审计确认为漏洞，但模型没有给出请求包（多为不涉及 HTTP 入口的类型）。',
  ABSENT_NO_RESULT: '结论为「存在漏洞」，但没有对应的审计原文，无从取到请求包。',
  NOT_CONFIRMED: 'AI 结论为「不是漏洞」，不提供请求包。',
  REVIEW_PENDING: 'AI 结论为待复核，尚无请求包。',
  NOT_AUDITED: '尚未进行 AI 审计，没有请求包。',
};
const STATUS_NOTE_UNKNOWN = '没有请求包，后端也没有给出原因说明。';

const MAX_ROUTES = 32;
const MAX_PATH = 2048;
const MAX_GRAPH = 128_000;
const MAX_PACKET = 256_000;
const METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'TRACE', 'CONNECT']);
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const ENCODED_CONTROL = /%(?:0[0-9a-f]|1[0-9a-f]|7f)/i;
const UNKNOWN_METHOD = '{{method}}';
/** 后端逐包可透传的来源标记与形态补全项（白名单：其余键一律不带进模板）。 */
const PACKET_ORIGINS: readonly HttpRequestOrigin[] = ['patrol-deep', 'merged-secondary'];
const PACKET_ADJUSTMENTS = ['version', 'host', 'crlf'];

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hash(text: string): string {
  let value = 2166136261;
  for (let i = 0; i < text.length; i += 1) {
    value = Math.imul(value ^ text.charCodeAt(i), 16777619);
  }
  return (value >>> 0).toString(16).padStart(8, '0');
}

function recordKey(record: HttpRequestRecord): string {
  return hash(`${typeof record.id}:${String(record.id).slice(0, 256)}`);
}

function routeEvidence(record: HttpRequestRecord): HttpRouteEvidence[] {
  const routes: HttpRouteEvidence[] = [];
  const append = (values: unknown) => {
    if (!Array.isArray(values)) return;
    for (const value of values.slice(0, MAX_ROUTES)) {
      if (object(value) && routes.length < MAX_ROUTES) routes.push(value as HttpRouteEvidence);
    }
  };
  append(record.entryReach);
  append(record.routeEvidence);
  if (typeof record.callGraph === 'string' && record.callGraph.length <= MAX_GRAPH) {
    try {
      const graph: unknown = JSON.parse(record.callGraph);
      if (object(graph)) append(graph.entryReach);
    } catch {
      // Invalid legacy graph data provides no route evidence.
    }
  }
  return routes;
}

/**
 * 双重转义兜底：模型把整条报文的换行二次转义（解析后为字面 \n/\" 序列且无任何真实换行）
 * 时还原为真实换行，与后端 HttpRequestSanitizer.repairDoubleEscaped 同口径。混合形态
 * （已含真实换行，JSON body 里可能嵌合法字面转义）不动，避免破坏报文正文。
 */
function repairDoubleEscapedText(text: string): string {
  if (/[\r\n]/.test(text) || !/\\[nr]/.test(text)) return text;
  return text
    .replace(/\\r\\n/g, '\r\n')
    .replace(/\\n/g, '\n')
    .replace(/\\r/g, '\r')
    .replace(/\\t/g, '\t')
    .replace(/\\"/g, '"');
}

function aiPacketText(value: Record<string, unknown>): string | null {
  for (const key of ['raw', 'request', 'http', 'requestText', 'content']) {
    const raw = value[key];
    if (typeof raw === 'string' && raw.trim() && raw.length <= MAX_PACKET) {
      const cleaned = repairDoubleEscapedText(raw.replace(/^\uFEFF/, ''));
      return cleaned.trim() ? cleaned : null;
    }
  }
  return null;
}

function aiPacketTemplates(record: HttpRequestRecord): HttpRequestTemplate[] {
  if (!Array.isArray(record.httpRequests)) return [];
  const result: HttpRequestTemplate[] = [];
  const seen = new Set<string>();
  // 一号多路径：给带 pathId 的包编展示序号（路径 #1/#2…），DB id 不直接示人
  const pathOrder = new Map<number, number>();
  const pathOrderOf = (pathId: number): number => {
    if (!pathOrder.has(pathId)) pathOrder.set(pathId, pathOrder.size + 1);
    return pathOrder.get(pathId)!;
  };
  for (const value of record.httpRequests.slice(0, MAX_ROUTES)) {
    if (!object(value)) continue;
    const requestText = aiPacketText(value);
    if (!requestText || seen.has(requestText)) continue;
    seen.add(requestText);
    const firstLine = requestText.split(/\r?\n/, 1)[0].trim();
    const match = firstLine.match(/^([A-Z]+)\s+(\S+)\s+HTTP\/\d(?:\.\d)?$/i);
    const method = match?.[1]?.toUpperCase() || (typeof value.method === 'string' ? value.method.toUpperCase() : 'HTTP');
    const path = match?.[2] || (typeof value.path === 'string' ? value.path : '');
    const pathId = typeof value.pathId === 'number' && Number.isFinite(value.pathId) ? value.pathId : undefined;
    const derived = value.derivedFromRepresentative === true;
    // 来源与形态补全走白名单透传：未登记的取值、越界的补全项一律不带进模板
    const origin = PACKET_ORIGINS.includes(value.origin as HttpRequestOrigin)
      ? value.origin as HttpRequestOrigin : undefined;
    const normalized = Array.isArray(value.normalized)
      ? value.normalized.filter((item): item is typeof PACKET_ADJUSTMENTS[number] =>
        typeof item === 'string' && PACKET_ADJUSTMENTS.includes(item)) : [];
    const finiteId = (candidate: unknown): number | undefined =>
      typeof candidate === 'number' && Number.isFinite(candidate) ? candidate : undefined;
    const suffix = pathId !== undefined ? ` · 路径#${pathOrderOf(pathId)}${derived ? '（代表）' : ''}` : '';
    const label = path ? `${method} ${path}${suffix}` : `HTTP 请求 ${result.length + 1}${suffix}`;
    const packet: HttpRequestTemplate = {
      id: `${recordKey(record)}-ai-${hash(requestText)}`,
      label,
      requestText,
      method,
      path,
      source: 'ai-packet',
      missingFields: [],
      ...(typeof value.entryLogicalId === 'string' ? { entryLogicalId: value.entryLogicalId } : {}),
      ...(value.entryMismatch === true ? { entryMismatch: true } : {}),
      ...(typeof value.expectedEntryRoute === 'string' && value.expectedEntryRoute
        && value.expectedEntryRoute.length <= 256 && !CONTROL.test(value.expectedEntryRoute)
        ? { expectedEntryRoute: value.expectedEntryRoute } : {}),
      ...(value.paramMismatch === true ? { paramMismatch: true } : {}),
      ...(typeof value.expectedParams === 'string' && value.expectedParams
        && value.expectedParams.length <= 256 && !CONTROL.test(value.expectedParams)
        ? { expectedParams: value.expectedParams } : {}),
      ...(pathId !== undefined ? { pathId } : {}),
      ...(typeof value.pathKey === 'string' && value.pathKey
        && value.pathKey.length <= 512 && !CONTROL.test(value.pathKey)
        ? { pathKey: value.pathKey } : {}),
      ...(derived ? { derivedFromRepresentative: true } : {}),
      ...(origin ? { origin } : {}),
      ...(normalized.length ? { normalized } : {}),
      ...(finiteId(value.sourceVulnerabilityId) !== undefined
        ? { sourceVulnerabilityId: finiteId(value.sourceVulnerabilityId) } : {}),
      ...(finiteId(value.patrolResultId) !== undefined
        ? { patrolResultId: finiteId(value.patrolResultId) } : {}),
    };
    result.push(packet);
  }
  return result;
}

function routeMethods(value: unknown): string[] {
  const text = Array.isArray(value) ? value.slice(0, 16).join(',') : value;
  if (typeof text !== 'string' || text.length > 128 || CONTROL.test(text)) return [UNKNOWN_METHOD];
  const tokens = text.toUpperCase().replace(/[\[\]"']/g, '').split(/[\s,|/;]+/).filter(Boolean);
  if (!tokens.length) return [UNKNOWN_METHOD];
  return [...new Set(tokens.map(token => {
    const method = token.replace(/^REQUESTMETHOD\./, '');
    return METHODS.has(method) ? method : UNKNOWN_METHOD;
  }))];
}

function placeholderName(raw: string, fallback: string): string {
  return raw.replace(/[^A-Za-z0-9_]/g, '_').slice(0, 48) || fallback;
}

function routePath(value: unknown): { path: string; fields: string[] } | null {
  if (typeof value !== 'string' || !value || value.length > MAX_PATH || CONTROL.test(value)) return null;
  let text = value.trim();
  // Accept relative routes only; an absolute URL never supplies a Host header or credentials.
  if (!text.startsWith('/') || text.startsWith('//')) return null;
  let decoded = text;
  for (let round = 0; round < 3; round += 1) {
    if (ENCODED_CONTROL.test(decoded)) return null;
    try {
      const next = decodeURIComponent(decoded);
      if (CONTROL.test(next)) return null;
      if (next === decoded) break;
      decoded = next;
    } catch {
      return null;
    }
  }
  const fields: string[] = [];
  const pathVariable = (name: string) => {
    const safe = placeholderName(name, 'path_parameter');
    fields.push(`path.${safe}`);
    return `{{${safe}}}`;
  };
  // Optional Express parameters are path syntax; all actual query values remain opaque.
  text = text.replace(/(:[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?)\?(?=\/|$)/g, '$1');
  const fragment = text.indexOf('#');
  if (fragment >= 0) text = text.slice(0, fragment);
  const separator = text.indexOf('?');
  const query = separator >= 0 ? text.slice(separator + 1) : '';
  text = separator >= 0 ? text.slice(0, separator) : text;
  // Transform path variables only, never placeholders or secret-looking values in the query.
  text = text.replace(/\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}/g, (_, name) => pathVariable(name));
  text = text.replace(/(?<!\{)\{([A-Za-z_][A-Za-z0-9_]*)(?::[^{}]*)?\}(?!\})/g,
    (_, name) => pathVariable(name));
  text = text.replace(/<(?:(?:[A-Za-z_][A-Za-z0-9_]*):)?([A-Za-z_][A-Za-z0-9_]*)>/g,
    (_, name) => pathVariable(name));
  text = text.replace(/:([A-Za-z_][A-Za-z0-9_]*)(?:\([^)]*\))?\??(?=\/|$|\?)/g,
    (_, name) => pathVariable(name));
  text = text.replace(/\*{1,2}/g, () => pathVariable('path'));
  const path = text;
  const withoutVariables = path.replace(/\{\{[A-Za-z0-9_]+\}\}/g, 'parameter');
  if (!path || /[\s{}<>"'`\\]/.test(withoutVariables) || /(?:^|\/)\.\.(?:\/|$)/.test(withoutVariables)) return null;
  const parameters: string[] = [];
  const parts = query ? query.split('&') : [];
  if (parts.length > 32) return null;
  for (const [index, part] of parts.entries()) {
    const name = part.split('=', 1)[0];
    let key: string;
    try { key = decodeURIComponent(name.replace(/\+/g, ' ')); } catch { return null; }
    // Preserve parameter names only. All route query values are deliberately discarded.
    if (!/^[A-Za-z0-9_.\[\]-]{1,64}$/.test(key)) return null;
    const safe = placeholderName(key, `parameter_${index + 1}`);
    fields.push(`query.${safe}`);
    parameters.push(`${encodeURIComponent(key)}={{query_${safe}}}`);
  }
  const resolved = path + (parameters.length ? '?' + parameters.join('&') : '');
  return resolved.length <= 4096 ? { path: resolved, fields: [...new Set(fields)] } : null;
}

function template(record: HttpRequestRecord, method: string, path: string,
  source: HttpRequestTemplate['source'], missing: string[], entryLogicalId?: unknown): HttpRequestTemplate {
  return {
    id: `${recordKey(record)}-${hash(`${method} ${path}`)}`,
    label: `${method} ${path}`,
    requestText: `${method} ${path} HTTP/1.1\r\nHost: {{host}}\r\nAccept: */*\r\n\r\n`,
    method, path, source,
    missingFields: [...new Set(['host', ...missing])],
    ...(typeof entryLogicalId === 'string' && entryLogicalId.length <= 256 && !CONTROL.test(entryLogicalId)
      ? { entryLogicalId } : {}),
  };
}

export function buildHttpRequestTemplates(record: HttpRequestRecord): HttpRequestTemplate[] {
  const aiPackets = aiPacketTemplates(record);
  if (aiPackets.length) return aiPackets;
  const result: HttpRequestTemplate[] = [];
  const seen = new Set<string>();
  for (const route of routeEvidence(record)) {
    const resolved = routePath(route.routeUri);
    if (!resolved) continue;
    for (const method of routeMethods(route.routeHttpMethod)) {
      const key = `${method} ${resolved.path}`;
      if (seen.has(key) || result.length >= MAX_ROUTES) continue;
      seen.add(key);
      result.push(template(record, method, resolved.path, 'route-evidence',
        [...resolved.fields, ...(method === UNKNOWN_METHOD ? ['method'] : [])], route.entryLogicalId));
    }
  }
  // 既没有请求包也没有可用的路由事实：返回空。此前这里兜一条「方法+路径」双占位的空模板，
  // 看着像请求却什么都说明不了——面板改为按 httpRequestStatus 说明没有请求包的原因。
  return result;
}

/**
 * 没有请求包时的原因说明；已有请求包或状态码未知/未下发时返回 null。
 * 状态码与说明一一对应（HTTP_REQUEST_STATUS_NOTES）；未登记的取值给通用说明。
 */
export function httpRequestStatusNote(record: HttpRequestRecord): string | null {
  if (aiPacketTemplates(record).length) return null;
  const status = typeof record.httpRequestStatus === 'string' ? record.httpRequestStatus.trim() : '';
  if (!status || status === 'PACKET_AI' || status === 'PACKET_PATROL_DEEP') return null;
  return `未产出请求包：${HTTP_REQUEST_STATUS_NOTES[status] ?? STATUS_NOTE_UNKNOWN}`;
}

export function httpRequestTemplateFilename(record: HttpRequestRecord, selected?: HttpRequestTemplate): string {
  const raw = String(record.vulnNo || record.id).slice(0, 128);
  const safe = raw.replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 56).replace(/^_+|_+$/g, '') || 'vulnerability';
  return `${safe}-${recordKey(record)}${selected ? '-' + hash(selected.id) : ''}.http`;
}

export function formatHttpRequestDownload(record: HttpRequestRecord, selected: HttpRequestTemplate): string {
  const current = buildHttpRequestTemplates(record).find(item => item.id === selected.id);
  if (!current || current.requestText !== selected.requestText) throw new Error('请求模板与当前漏洞不匹配');
  const sourceLabel = current.source === 'ai-packet'
    ? current.origin === 'patrol-deep' ? '入口巡检深审输出（未验证）'
      : current.origin === 'merged-secondary' ? `同入口合并行 #${current.sourceVulnerabilityId} 的审计输出（未验证）`
      : 'AI 审计输出（未验证）'
    : '入口路由（未验证模板）';
  const intro = current.source === 'ai-packet'
    ? '# AI 提供的 HTTP 请求包；平台未发送请求，不能作为已验证复现证据。\n'
    : '# 未验证的 HTTP 请求模板；未发送请求，不能作为漏洞复现或验证证据。\n';
  const normalizedLabels: Record<string, string> = { version: 'HTTP 版本', host: 'Host 占位', crlf: 'CRLF 换行' };
  return intro
    + `# 来源：${sourceLabel}\n`
    + (current.normalized && current.normalized.length
      ? `# 平台补全（仅补形态，不改内容）：${current.normalized.map(item => normalizedLabels[item] ?? item).join('、')}\n`
      : '')
    + (current.pathId !== undefined
      ? `# 路径归属：${current.derivedFromRepresentative ? '组会话代表路径补收' : '多路径之一'}（一号多路径，报文对应该路径入口）\n`
      : '')
    + (current.entryMismatch
      ? `# 警告：该请求行与入口清单权威路由不一致${current.expectedEntryRoute ? `（期望：${current.expectedEntryRoute}）` : ''}，重放前须人工核对。\n`
      : '')
    + (current.paramMismatch
      ? `# 警告：该请求的参数名与入口形参不一致${current.expectedParams ? `（入口参数：${current.expectedParams}）` : ''}，重放前须按入口签名改写字段名。\n`
      : '')
    + (current.missingFields.length ? `# 待填写/确认：${current.missingFields.join(', ')}\n` : '')
    + '\n'
    + current.requestText;
}
