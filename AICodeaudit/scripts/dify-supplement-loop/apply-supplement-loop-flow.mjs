#!/usr/bin/env node
/**
 * Phase B — 灰度 Dify 补码支路草案（仅写草稿，不发布）。
 *
 * 在现有「测试 batch-git」应用草稿上扩展：
 *   PE → IF(need_more_information) → HTTP supplement-methods → 模板 → 再审 LLM → PE → …
 *   否 → 组装严格 JSON → Answer
 *
 * 环境变量：
 *   DIFY_BASE / DIFY_APP_ID / DIFY_EMAIL / DIFY_PASSWORD
 *   SUPPLEMENT_API_URL  默认 http://host.docker.internal:8080/api/ai-audit/supplement-methods
 *   APPLY=1             真正写入草稿；默认 dry-run 只打印节点计划
 *   EXPORT_DSL=1        从草稿/导出固化备用模版 AI代码审计应用.supplement.template.yml（不 publish）
 *   EXPORT_OUT          可选，覆盖写出路径
 *
 * 注意：建设期默认 ai.audit.supplement-in-dify=false，后端不会签发 audit_token；
 * 本脚本只准备 Dify 侧节点，联调需在测试环境手动 register 或 Phase D 后再挂默认流量。
 */
import { writeFileSync, readFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const BASE = process.env.DIFY_BASE || 'http://localhost';
const APP = process.env.DIFY_APP_ID || '0e43b1ad-31c3-4453-8be9-5053f75cf9d6';
const EMAIL = process.env.DIFY_EMAIL || '952878881@qq.com';
const PASSWORD = process.env.DIFY_PASSWORD || 'Rebeyond@2026';
const SUPPLEMENT_API_URL =
  process.env.SUPPLEMENT_API_URL ||
  'http://host.docker.internal:8080/api/ai-audit/supplement-methods';
const APPLY = process.env.APPLY === '1';
const EXPORT_DSL = process.env.EXPORT_DSL === '1';
const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const DEFAULT_EXPORT_OUT = resolve(
  SCRIPT_DIR,
  '../../backend/src/main/resources/AI代码审计应用.supplement.template.yml',
);
const PRIMARY_TEMPLATE_PATH = resolve(
  SCRIPT_DIR,
  '../../backend/src/main/resources/AI代码审计应用.template.yml',
);

const NEW_IDS = {
  ifNeedMore: '1788001000001',
  httpSupplement: '1788001000002',
  parseSupplement: '1788001000003',
  templateSupplement: '1788001000004',
  reAudit: '1788001000005',
  pe2: '1788001000006',
  code2: '1788001000007',
};

const AUDIT_TOKEN_DESC_SUFFIX = ' [旁路] inputs.audit_token 供灰度补码 HTTP；默认后端仍自循环补码。';
const DEFAULT_HTTP_TIMEOUT = { connect: 10, read: 30, write: 30 };
const DEFAULT_HTTP_RETRY_CONFIG = {
  enabled: false,
  max_retries: 1,
  retry_interval: 1000,
  exponential_backoff: {
    enabled: false,
    multiplier: 2,
    max_interval: 10000,
  },
};
const SUPPLEMENT_TEMPLATE = `{{ original_query }}

## 按需补充代码
{{ supplement_text }}

请结合补充代码按污点三条件给结论；禁止编造未提供的代码。`;

function buildReauditPrompt(templateNodeId) {
  return `{{#${templateNodeId}.output#}}`;
}

const PLAN = {
  startVariablesToAdd: [
    {
      variable: 'audit_token',
      label: '补码 Token',
      required: false,
      type: 'text-input',
      max_length: 512,
      default: '',
      hint: '后端签发的旁路 audit_token；建设期可空（后端仍走 Java 补码）',
    },
  ],
  nodes: [
    {
      id: NEW_IDS.ifNeedMore,
      type: 'if-else',
      title: '是否点名补码',
      desc: 'need_more_information==true 且 requested_methods 非空 → HTTP 取码；否则组装 JSON',
    },
    {
      id: NEW_IDS.httpSupplement,
      type: 'http-request',
      title: 'HTTP 补码取码',
      method: 'POST',
      url: SUPPLEMENT_API_URL,
      body: {
        auditToken: '{{#sys.audit_token#}} 或 Start.audit_token',
        requestedMethods: '来自 PE.requested_methods',
        reason: '来自 PE.information_request_reason',
      },
    },
    {
      id: NEW_IDS.templateSupplement,
      type: 'template-transform',
      title: '拼装补码再审提示',
      note: '## 按需补充代码\\n{{supplementText}}\\n\\n请结合补充代码按污点三条件给结论；禁止编造未提供的代码。',
    },
    {
      id: NEW_IDS.reAudit,
      type: 'llm',
      title: '补码再审大模型',
      memory: 50,
    },
    {
      id: NEW_IDS.pe2,
      type: 'parameter-extractor',
      title: '再审参数提取（16字段）',
    },
  ],
  edges: [
    'PE → IF need_more',
    'IF false → Code 组装严格JSON → Answer',
    'IF true → HTTP → Parse → Template → reAudit LLM → PE2 → Code2 → Answer',
  ],
  safety: [
    '本脚本默认 dry-run；APPLY=1 才写草稿',
    '绝不自动 publish',
    '不改生产默认 DSL / 默认 Key',
    '后端开关保持 false，直至 Cutover Checklist',
  ],
};

async function login() {
  const encodedPassword = Buffer.from(PASSWORD, 'utf8').toString('base64');
  const res = await fetch(`${BASE}/console/api/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: EMAIL,
      password: encodedPassword,
      language: 'zh-Hans',
      remember_me: true,
    }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(`login failed ${res.status}: ${JSON.stringify(body)}`);
  }
  const setCookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
  const cookieHeader = setCookies.map((c) => c.split(';')[0]).join('; ');
  const cookieMap = Object.fromEntries(
    cookieHeader
      .split(';')
      .map((x) => x.trim())
      .filter(Boolean)
      .map((kv) => {
        const i = kv.indexOf('=');
        return i < 0 ? [kv, ''] : [kv.slice(0, i), kv.slice(i + 1)];
      }),
  );
  const token =
    body?.data?.access_token ||
    body?.access_token ||
    body?.token ||
    cookieMap.access_token ||
    null;
  return { token, cookie: cookieHeader, csrf: cookieMap.csrf_token || '' };
}

async function api(auth, path, { method = 'GET', body } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (auth.token) headers.Authorization = `Bearer ${auth.token}`;
  if (auth.cookie) headers.Cookie = auth.cookie;
  if (auth.csrf) headers['X-CSRF-Token'] = auth.csrf;
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  if (!res.ok) {
    throw new Error(`${method} ${path} -> ${res.status}: ${text.slice(0, 500)}`);
  }
  return json;
}

function edge(source, sourceHandle, target, sourceType, targetType) {
  return {
    id: `${source}-${sourceHandle}-${target}-target`,
    source,
    sourceHandle,
    target,
    targetHandle: 'target',
    type: 'custom',
    zIndex: 0,
    data: {
      isInIteration: false,
      isInLoop: false,
      sourceType,
      targetType,
    },
  };
}

function ensureAuditTokenVariable(draft) {
  const start = draft.graph.nodes.find((n) => n.data?.type === 'start');
  if (!start) {
    throw new Error('start node not found');
  }
  const vars = start.data.variables || [];
  if (!vars.some((v) => v.variable === 'audit_token')) {
    vars.push({
      default: '',
      hint: '后端签发的旁路 audit_token；建设期可空',
      label: '补码 Token',
      max_length: 512,
      options: [],
      placeholder: '',
      required: false,
      type: 'text-input',
      variable: 'audit_token',
    });
    start.data.variables = vars;
  }
  const desc = start.data.desc || '';
  const normalized = desc.replace(new RegExp(`(?:\\s*${AUDIT_TOKEN_DESC_SUFFIX.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')})+$`), '');
  start.data.desc = `${normalized}${AUDIT_TOKEN_DESC_SUFFIX}`;
  return draft;
}

function firstNode(graph, predicate) {
  return graph.nodes.find(predicate);
}

function firstNodeByType(graph, type) {
  return firstNode(graph, (n) => n.data?.type === type);
}

function firstNodeByTitle(graph, type, titlePattern) {
  return firstNode(graph, (n) => n.data?.type === type
    && typeof n.data?.title === 'string'
    && titlePattern.test(n.data.title));
}

function customNode(id, type, title, desc, position, width, height, extraData = {}) {
  return {
    id,
    type: 'custom',
    width,
    height,
    sourcePosition: 'right',
    targetPosition: 'left',
    position,
    positionAbsolute: { ...position },
    selected: false,
    data: {
      type,
      title,
      desc,
      selected: false,
      ...extraData,
    },
  };
}

function deepClone(value) {
  return JSON.parse(JSON.stringify(value));
}

function buildSupplementHttpBody(startNodeId, peNodeId) {
  return `{
  "auditToken": "{{#${startNodeId}.audit_token#}}",
  "requestedMethods": {{#${peNodeId}.requested_methods#}},
  "reason": "{{#${peNodeId}.information_request_reason#}}",
  "method": "{{#${peNodeId}.method#}}"
}`;
}

function buildParseCodeNode(httpNodeId, httpNode) {
  return customNode(
    NEW_IDS.parseSupplement,
    'code',
    '解析补码响应',
    '提取 supplementText 纯文本供模板继续审计',
    { x: (httpNode?.position?.x ?? 680) + 300, y: (httpNode?.position?.y ?? 280) + 240 },
    244,
    128,
    {
      code_language: 'python3',
      code: `import json

def main(http_body: str) -> dict:
    text = http_body or ""
    supplement = text
    if text:
        try:
            payload = json.loads(text)
            if isinstance(payload, dict):
                supplement = payload.get("supplementText") or payload.get("supplement_text") or text
        except Exception:
            supplement = text
    return {
        "result": supplement,
    }
`,
      variables: [
        {
          variable: 'http_body',
          value_selector: [httpNodeId, 'body'],
          value_type: 'string',
        },
      ],
      outputs: {
        result: {
          type: 'string',
          children: null,
        },
      },
    },
  );
}

function ensureNode(graph, node) {
  const existing = graph.nodes.find((n) => n.id === node.id);
  if (existing) {
    existing.type = node.type;
    existing.width = node.width;
    existing.height = node.height;
    existing.sourcePosition = node.sourcePosition;
    existing.targetPosition = node.targetPosition;
    existing.position = node.position;
    existing.positionAbsolute = { ...node.positionAbsolute };
    existing.selected = false;
    existing.data = { ...node.data, selected: false };
    return existing;
  }
  graph.nodes.push(node);
  return node;
}

function ensureEdge(graph, edgeDef) {
  const exists = graph.edges.some((e) =>
    e.source === edgeDef.source
    && e.sourceHandle === edgeDef.sourceHandle
    && e.target === edgeDef.target
    && e.targetHandle === edgeDef.targetHandle);
  if (!exists) {
    graph.edges.push(edgeDef);
  }
}

function removeEdges(graph, predicate) {
  graph.edges = graph.edges.filter((edge) => !predicate(edge));
}

function requireNode(graph, id, type) {
  const node = graph.nodes.find((n) => n.id === id);
  if (!node) {
    throw new Error(`node not found: ${id}`);
  }
  if (type && node.data?.type !== type) {
    throw new Error(`node type mismatch for ${id}: expected ${type}, got ${node.data?.type}`);
  }
  return node;
}

function requireEdge(graph, source, sourceHandle, target, targetHandle) {
  const edgeDef = graph.edges.find((e) =>
    e.source === source
    && e.sourceHandle === sourceHandle
    && e.target === target
    && e.targetHandle === targetHandle);
  if (!edgeDef) {
    throw new Error(`edge not found: ${source}.${sourceHandle} -> ${target}.${targetHandle}`);
  }
  return edgeDef;
}

function buildHttpRequestNode(peNode, startNodeId, peNodeId) {
  return customNode(
    NEW_IDS.httpSupplement,
    'http-request',
    'HTTP 补码取码',
    '调用平台补码 API，回填 supplementText',
    { x: (peNode?.position?.x ?? 680) + 280, y: (peNode?.position?.y ?? 280) + 240 },
    244,
    128,
    {
      variables: [],
      method: 'POST',
      url: SUPPLEMENT_API_URL,
      authorization: {
        type: 'no-auth',
        config: null,
      },
      headers: '',
      params: '',
      body: {
        type: 'json',
        data: buildSupplementHttpBody(startNodeId, peNodeId),
      },
      ssl_verify: true,
      timeout: { ...DEFAULT_HTTP_TIMEOUT },
      retry_config: deepClone(DEFAULT_HTTP_RETRY_CONFIG),
    },
  );
}

function buildTemplateNode(peNode) {
  return customNode(
    NEW_IDS.templateSupplement,
    'template-transform',
    '拼装补码再审提示',
    '将补码内容拼成再审提示词',
    { x: (peNode?.position?.x ?? 680) + 560, y: (peNode?.position?.y ?? 280) + 240 },
    244,
    104,
    {
      template: SUPPLEMENT_TEMPLATE,
      variables: [
        {
          variable: 'original_query',
          value_selector: ['sys', 'query'],
          value_type: 'string',
        },
        {
          variable: 'supplement_text',
          value_selector: [NEW_IDS.parseSupplement, 'result'],
          value_type: 'string',
        },
      ],
    },
  );
}

function buildReAuditNode(baseLlmNode, peNode) {
  const baseData = deepClone(baseLlmNode?.data || {});
  delete baseData.type;
  delete baseData.title;
  delete baseData.desc;
  delete baseData.selected;
  return customNode(
    NEW_IDS.reAudit,
    'llm',
    '补码再审大模型',
    '再审补充后的方法代码并输出结构化结论',
    { x: (peNode?.position?.x ?? 680) + 840, y: (peNode?.position?.y ?? 280) + 240 },
    244,
    128,
    {
      ...baseData,
      model: baseData.model || {
        provider: '',
        name: '',
        mode: 'chat',
        completion_params: { temperature: 0.7 },
      },
      prompt_template: [
        {
          role: 'system',
          text: buildReauditPrompt(NEW_IDS.templateSupplement),
        },
      ],
      context: baseData.context || {
        enabled: false,
        variable_selector: [],
      },
      memory: baseData.memory || {
        query_prompt_template: '{{#sys.query#}}\n\n{{#sys.files#}}',
        role_prefix: { user: '', assistant: '' },
        window: {
          enabled: true,
          size: 50,
        },
      },
      vision: baseData.vision || {
        enabled: false,
      },
    },
  );
}

function buildParameterExtractorNode(basePeNode, peNode) {
  const baseData = deepClone(basePeNode?.data || {});
  delete baseData.type;
  delete baseData.title;
  delete baseData.desc;
  delete baseData.selected;
  return customNode(
    NEW_IDS.pe2,
    'parameter-extractor',
    '再审参数提取（16字段）',
    '从补码再审结果中提取 16 字段 JSON',
    { x: (peNode?.position?.x ?? 680) + 1120, y: (peNode?.position?.y ?? 280) + 240 },
    244,
    128,
    {
      ...baseData,
      query: [NEW_IDS.reAudit, 'text'],
      reasoning_mode: baseData.reasoning_mode || 'prompt',
      vision: baseData.vision || {
        enabled: false,
      },
    },
  );
}

/**
 * 克隆「组装严格JSON」，把变量选择器从首轮 PE/审计 LLM 切到再审 PE2/再审 LLM。
 * Dify IF 条件无法随环切换数据源，因此用单轮补码串联，避免 pe2→IF 假环。
 */
function buildCodeFromPe2(baseCodeNode, basePeNodeId, baseLlmNodeId) {
  const baseData = deepClone(baseCodeNode?.data || {});
  delete baseData.type;
  delete baseData.title;
  delete baseData.desc;
  delete baseData.selected;
  const variables = Array.isArray(baseData.variables)
    ? baseData.variables.map((v) => {
      const sel = Array.isArray(v.value_selector) ? [...v.value_selector] : null;
      if (!sel || sel.length < 2) {
        return v;
      }
      if (v.variable === 'audit_text' || (sel[0] === baseLlmNodeId && sel[1] === 'text')) {
        return { ...v, value_selector: [NEW_IDS.reAudit, 'text'] };
      }
      if (sel[0] === basePeNodeId) {
        return { ...v, value_selector: [NEW_IDS.pe2, sel[1]] };
      }
      return v;
    })
    : [];
  return customNode(
    NEW_IDS.code2,
    'code',
    '组装严格JSON（补码后再审）',
    '使用再审参数提取结果组装后端可解析的严格 JSON',
    {
      x: (baseCodeNode?.position?.x ?? 980) + 80,
      y: (baseCodeNode?.position?.y ?? 296) + 280,
    },
    baseCodeNode?.width || 242,
    baseCodeNode?.height || 54,
    {
      ...baseData,
      code_language: baseData.code_language || 'python3',
      code: baseData.code || '',
      variables,
      outputs: baseData.outputs || {
        json_text: { type: 'string', children: null },
      },
    },
  );
}

function reflowSupplementNodes(graph, peNode, codeNode) {
  const startNode = graph.nodes.find((n) => n.data?.type === 'start');
  const baseLlmNode = firstNodeByTitle(graph, 'llm', /代码审计大模型|审计大模型/);
  const basePeNode = firstNodeByTitle(graph, 'parameter-extractor', /参数提取器|参数提取/);
  const answerNode = firstNodeByType(graph, 'answer');
  if (!startNode) {
    throw new Error('start node not found');
  }
  if (!baseLlmNode) {
    throw new Error('base llm node not found');
  }
  if (!basePeNode) {
    throw new Error('base parameter extractor node not found');
  }
  if (!answerNode) {
    throw new Error('answer node not found');
  }

  const ifNodeData = {
    cases: [
      {
        case_id: 'true',
        id: 'true',
        logical_operator: 'and',
        conditions: [
          {
            id: 'audit-token-needed',
            varType: 'boolean',
            variable_selector: [basePeNode.id, 'need_more_information'],
            comparison_operator: 'is',
            value: true,
          },
          {
            id: 'requested-methods-needed',
            varType: 'array[string]',
            variable_selector: [basePeNode.id, 'requested_methods'],
            comparison_operator: 'not empty',
            value: '',
          },
        ],
      },
    ],
  };
  ensureNode(graph, customNode(
    NEW_IDS.ifNeedMore,
    'if-else',
    '是否点名补码',
    'need_more_information==true 且 requested_methods 非空 → HTTP 取码；否则组装 JSON',
    { x: (peNode?.position?.x ?? 680) + 300, y: (peNode?.position?.y ?? 280) + 240 },
    244,
    126,
    ifNodeData,
  ));

  ensureNode(graph, buildHttpRequestNode(peNode, startNode.id, basePeNode.id));
  ensureNode(graph, buildParseCodeNode(NEW_IDS.httpSupplement, graph.nodes.find((n) => n.id === NEW_IDS.httpSupplement)));
  ensureNode(graph, buildTemplateNode(peNode));
  ensureNode(graph, buildReAuditNode(baseLlmNode, peNode));
  ensureNode(graph, buildParameterExtractorNode(basePeNode, peNode));
  ensureNode(graph, buildCodeFromPe2(codeNode, basePeNode.id, baseLlmNode.id));

  const ifNode = graph.nodes.find((n) => n.id === NEW_IDS.ifNeedMore);
  const httpNode = graph.nodes.find((n) => n.id === NEW_IDS.httpSupplement);
  const parseNode = graph.nodes.find((n) => n.id === NEW_IDS.parseSupplement);
  const templateNode = graph.nodes.find((n) => n.id === NEW_IDS.templateSupplement);
  const reAuditNode = graph.nodes.find((n) => n.id === NEW_IDS.reAudit);
  const pe2Node = graph.nodes.find((n) => n.id === NEW_IDS.pe2);
  const code2Node = graph.nodes.find((n) => n.id === NEW_IDS.code2);

  // 切断旧 PE→Code 直连与任何 pe2→IF 假环
  removeEdges(graph, (edge) => edge.source === peNode.id && edge.target === codeNode.id);
  removeEdges(graph, (edge) => edge.source === NEW_IDS.pe2 && edge.target === NEW_IDS.ifNeedMore);
  removeEdges(graph, (edge) => edge.source === NEW_IDS.reAudit && edge.target === NEW_IDS.ifNeedMore);

  ensureEdge(graph, edge(peNode.id, 'source', ifNode.id, peNode.data.type, ifNode.data.type));
  ensureEdge(graph, edge(ifNode.id, 'true', httpNode.id, ifNode.data.type, httpNode.data.type));
  ensureEdge(graph, edge(ifNode.id, 'false', codeNode.id, ifNode.data.type, codeNode.data.type || 'code'));
  ensureEdge(graph, edge(httpNode.id, 'source', parseNode.id, httpNode.data.type, parseNode.data.type));
  ensureEdge(graph, edge(parseNode.id, 'source', templateNode.id, parseNode.data.type, templateNode.data.type));
  ensureEdge(graph, edge(templateNode.id, 'source', reAuditNode.id, templateNode.data.type, reAuditNode.data.type));
  ensureEdge(graph, edge(reAuditNode.id, 'source', pe2Node.id, reAuditNode.data.type, pe2Node.data.type));
  ensureEdge(graph, edge(pe2Node.id, 'source', code2Node.id, pe2Node.data.type, code2Node.data.type));
  ensureEdge(graph, edge(code2Node.id, 'source', answerNode.id, code2Node.data.type, answerNode.data.type));
  // 保底：首轮审计主链与答案出口仍在
  ensureEdge(graph, edge(baseLlmNode.id, 'source', basePeNode.id, baseLlmNode.data.type, basePeNode.data.type));
  ensureEdge(graph, edge(codeNode.id, 'source', answerNode.id, codeNode.data.type || 'code', answerNode.data.type));
  const ragIf = firstNodeByType(graph, 'if-else');
  // 顶层 RAG 分流（排除补码 IF）
  if (ragIf && ragIf.id !== NEW_IDS.ifNeedMore) {
    ensureEdge(graph, edge(ragIf.id, 'false', baseLlmNode.id, ragIf.data.type, baseLlmNode.data.type));
  }

  // 答案节点同时接收首轮 Code 与补码后再审 Code2（同一次运行只会有一路有值）
  const ragNode = firstNodeByTitle(graph, 'llm', /知识库|RAG/);
  const parts = [
    `{{#${codeNode.id}.json_text#}}`,
    `{{#${NEW_IDS.code2}.json_text#}}`,
  ];
  if (ragNode) {
    parts.push(`{{#${ragNode.id}.text#}}`);
  }
  answerNode.data.answer = parts.join('');
  answerNode.data.desc = '对外回复：首轮 JSON / 补码再审 JSON / RAG 文本三选一；Java 只消费 answer 文本。';
}

function applyFlow(draft) {
  const graph = draft.graph;
  const start = firstNodeByType(graph, 'start');
  if (!start) {
    throw new Error('start node not found');
  }
  const pe = firstNodeByTitle(graph, 'parameter-extractor', /参数提取|提取/);
  if (!pe || pe.id === NEW_IDS.pe2) {
    throw new Error('parameter extractor node not found');
  }
  const codeNode = firstNode(graph, (n) => n.data?.type === 'code'
    && typeof n.data?.title === 'string'
    && /^组装严格JSON$/.test(n.data.title.trim()));
  if (!codeNode) {
    throw new Error('code node not found');
  }
  ensureAuditTokenVariable(draft);
  reflowSupplementNodes(graph, pe, codeNode);
  return draft;
}

function validateFlow(draft) {
  const graph = draft.graph;
  const startBase = firstNodeByType(graph, 'start');
  const peBase = firstNode(graph, (n) => n.data?.type === 'parameter-extractor'
    && n.id !== NEW_IDS.pe2
    && typeof n.data?.title === 'string'
    && /参数提取/.test(n.data.title));
  const codeBase = firstNode(graph, (n) => n.data?.type === 'code'
    && typeof n.data?.title === 'string'
    && /^组装严格JSON$/.test(n.data.title.trim()));
  const answerBase = firstNodeByType(graph, 'answer');
  if (!startBase) {
    throw new Error('start node not found');
  }
  if (!peBase) {
    throw new Error('parameter extractor node not found');
  }
  if (!codeBase) {
    throw new Error('base code node not found');
  }
  if (!answerBase) {
    throw new Error('answer node not found');
  }
  const start = requireNode(graph, startBase.id, 'start');
  const pe = requireNode(graph, peBase.id, 'parameter-extractor');
  const codeNode = requireNode(graph, codeBase.id, 'code');
  const answerNode = requireNode(graph, answerBase.id, 'answer');
  const ifNode = requireNode(graph, NEW_IDS.ifNeedMore, 'if-else');
  const httpNode = requireNode(graph, NEW_IDS.httpSupplement, 'http-request');
  const parseNode = requireNode(graph, NEW_IDS.parseSupplement, 'code');
  const templateNode = requireNode(graph, NEW_IDS.templateSupplement, 'template-transform');
  const reAuditNode = requireNode(graph, NEW_IDS.reAudit, 'llm');
  const pe2Node = requireNode(graph, NEW_IDS.pe2, 'parameter-extractor');
  const code2Node = requireNode(graph, NEW_IDS.code2, 'code');

  if (!Array.isArray(start.data.variables) || !start.data.variables.some((v) => v.variable === 'audit_token')) {
    throw new Error('audit_token variable missing on start node');
  }
  if (!templateNode.data.template.includes('{{ supplement_text }}')) {
    throw new Error('template node does not reference supplement_text');
  }
  if (!Array.isArray(templateNode.data.variables) || !templateNode.data.variables.some((v) => v.variable === 'original_query')) {
    throw new Error('template node missing original_query variable');
  }
  if (!Array.isArray(templateNode.data.variables) || !templateNode.data.variables.some((v) => v.variable === 'supplement_text')) {
    throw new Error('template node missing supplement_text variable');
  }
  if (!Array.isArray(pe2Node.data.parameters) || pe2Node.data.parameters.length < 16) {
    throw new Error('parameter extractor node missing expected parameters');
  }
  if (!reAuditNode.data.prompt_template?.[0]?.text || reAuditNode.data.prompt_template[0].text !== buildReauditPrompt(NEW_IDS.templateSupplement)) {
    throw new Error('reAudit node prompt is not chained from template output');
  }
  if (!String(answerNode.data.answer || '').includes(`{{#${NEW_IDS.code2}.json_text#}}`)) {
    throw new Error('answer node does not include code2.json_text');
  }

  requireEdge(graph, pe.id, 'source', ifNode.id, 'target');
  requireEdge(graph, ifNode.id, 'true', httpNode.id, 'target');
  requireEdge(graph, ifNode.id, 'false', codeNode.id, 'target');
  requireEdge(graph, httpNode.id, 'source', parseNode.id, 'target');
  requireEdge(graph, parseNode.id, 'source', templateNode.id, 'target');
  requireEdge(graph, templateNode.id, 'source', reAuditNode.id, 'target');
  requireEdge(graph, reAuditNode.id, 'source', pe2Node.id, 'target');
  requireEdge(graph, pe2Node.id, 'source', code2Node.id, 'target');
  requireEdge(graph, code2Node.id, 'source', answerNode.id, 'target');

  const badLoop = graph.edges.some((e) => e.source === NEW_IDS.pe2 && e.target === NEW_IDS.ifNeedMore);
  if (badLoop) {
    throw new Error('pe2 must not loop back to IF (Dify IF selectors are static)');
  }
}

function printDraftSummary(draft) {
  const graph = draft.graph;
  const byTitle = Object.fromEntries(
    (graph.nodes || []).map((n) => [n.id, `${n.data?.title || '?'}(${n.data?.type || '?'})`]),
  );
  console.log('--- draft nodes ---');
  for (const n of graph.nodes || []) {
    console.log(`- ${byTitle[n.id]}`);
  }
  console.log('--- draft edges ---');
  for (const e of graph.edges || []) {
    console.log(`- ${byTitle[e.source]} --${e.sourceHandle}--> ${byTitle[e.target]}`);
  }
  const answer = (graph.nodes || []).find((n) => n.data?.type === 'answer');
  console.log('answer template:', answer?.data?.answer);
  const checks = {
    hasPe2: !!(graph.nodes || []).find((n) => n.id === NEW_IDS.pe2),
    hasCode2: !!(graph.nodes || []).find((n) => n.id === NEW_IDS.code2),
    reAuditToPe2: !!(graph.edges || []).find((e) => e.source === NEW_IDS.reAudit && e.target === NEW_IDS.pe2),
    pe2ToCode2: !!(graph.edges || []).find((e) => e.source === NEW_IDS.pe2 && e.target === NEW_IDS.code2),
    code2ToAnswer: !!(graph.edges || []).find((e) => e.source === NEW_IDS.code2 && e.target === answer?.id),
    pe2NotLoopingIf: !(graph.edges || []).find((e) => e.source === NEW_IDS.pe2 && e.target === NEW_IDS.ifNeedMore),
  };
  console.log('chain checks:', checks);
  const failed = Object.entries(checks).filter(([, v]) => !v);
  if (failed.length) {
    throw new Error('chain incomplete: ' + failed.map(([k]) => k).join(', '));
  }
}

/**
 * 用 Python/PyYAML 合并：export 或 draft graph → 备用模版；补回 knowledge-retrieval；模型占位符化。
 */
function buildSupplementTemplateYaml({ exportYaml, draft, primaryTemplatePath, outPath }) {
  const payload = {
    exportYaml: exportYaml || null,
    draftGraph: draft?.graph || null,
    draftFeatures: draft?.features || null,
    draftEnv: draft?.environment_variables || [],
    draftConv: draft?.conversation_variables || [],
    primaryTemplatePath,
    outPath,
    newIds: NEW_IDS,
  };
  const py = `
import json, sys, copy
import yaml

payload = json.loads(sys.stdin.read())
primary_path = payload["primaryTemplatePath"]
out_path = payload["outPath"]
new_ids = payload["newIds"]

with open(primary_path, "r", encoding="utf-8") as f:
    primary = yaml.safe_load(f)

root = None
if payload.get("exportYaml"):
    root = yaml.safe_load(payload["exportYaml"])
if not isinstance(root, dict):
    root = copy.deepcopy(primary)

# 壳层对齐主模版（可导入、可 patch）
if isinstance(primary.get("app"), dict):
    app = root.setdefault("app", {})
    for k in ("description", "icon", "icon_background", "mode", "use_icon_as_answer_icon"):
        if k in primary["app"]:
            app[k] = primary["app"][k]
    app["name"] = primary["app"].get("name", "AI代码审计应用")
if "dependencies" in primary:
    root["dependencies"] = primary["dependencies"]
if "kind" in primary:
    root["kind"] = primary["kind"]
if "version" in primary:
    root["version"] = primary["version"]

workflow = root.setdefault("workflow", {})
if payload.get("draftFeatures") is not None:
    workflow["features"] = payload["draftFeatures"]
elif "features" in primary.get("workflow", {}):
    workflow.setdefault("features", primary["workflow"]["features"])
if payload.get("draftEnv") is not None:
    workflow["environment_variables"] = payload["draftEnv"]
if payload.get("draftConv") is not None:
    workflow["conversation_variables"] = payload["draftConv"]

if payload.get("draftGraph"):
    workflow["graph"] = payload["draftGraph"]
graph = workflow.get("graph")
if not isinstance(graph, dict):
    raise SystemExit("workflow.graph missing")

nodes = graph.setdefault("nodes", [])
edges = graph.setdefault("edges", [])

def node_type(n):
    d = n.get("data") or {}
    return d.get("type")

def node_title(n):
    d = n.get("data") or {}
    return str(d.get("title") or "")

has_kr = any(node_type(n) == "knowledge-retrieval" for n in nodes)
if not has_kr:
    primary_graph = (primary.get("workflow") or {}).get("graph") or {}
    primary_nodes = primary_graph.get("nodes") or []
    primary_edges = primary_graph.get("edges") or []
    kr = next((n for n in primary_nodes if node_type(n) == "knowledge-retrieval"), None)
    if kr is None:
        raise SystemExit("primary template missing knowledge-retrieval")
    nodes.append(copy.deepcopy(kr))
    kr_id = str(kr.get("id"))
    rag_if = next((n for n in nodes if node_type(n) == "if-else" and str(n.get("id")) != new_ids["ifNeedMore"]), None)
    audit = next((n for n in nodes if node_type(n) == "llm" and "代码审计" in node_title(n)), None)
    if rag_if is None or audit is None:
        raise SystemExit("cannot graft KR: missing RAG if-else or audit LLM")
    rag_if_id = str(rag_if.get("id"))
    audit_id = str(audit.get("id"))
    # 去掉 if-false → audit 直连，改为 if-false → KR → audit
    edges[:] = [
        e for e in edges
        if not (
            str(e.get("source")) == rag_if_id
            and str(e.get("sourceHandle")) == "false"
            and str(e.get("target")) == audit_id
        )
    ]
    def mk_edge(source, handle, target, st, tt):
        return {
            "id": f"{source}-{handle}-{target}-target",
            "source": source,
            "sourceHandle": handle,
            "target": target,
            "targetHandle": "target",
            "type": "custom",
            "zIndex": 0,
            "data": {
                "isInIteration": False,
                "isInLoop": False,
                "sourceType": st,
                "targetType": tt,
            },
        }
    edges.append(mk_edge(rag_if_id, "false", kr_id, "if-else", "knowledge-retrieval"))
    # 若主模版有 KR→audit 边则复用结构
    kr_to_audit = next(
        (
            e for e in primary_edges
            if str(e.get("source")) == kr_id and str(e.get("target")) == str(
                next((n for n in primary_nodes if "代码审计" in node_title(n)), {}).get("id")
            )
        ),
        None,
    )
    if kr_to_audit:
        e = copy.deepcopy(kr_to_audit)
        e["target"] = audit_id
        e["id"] = f"{kr_id}-source-{audit_id}-target"
        if isinstance(e.get("data"), dict):
            e["data"]["targetType"] = "llm"
        edges.append(e)
    else:
        edges.append(mk_edge(kr_id, "source", audit_id, "knowledge-retrieval", "llm"))

# 模型占位符（含补码再审大模型）
for n in nodes:
    d = n.get("data") or {}
    if d.get("type") != "llm":
        continue
    model = d.get("model")
    if not isinstance(model, dict):
        continue
    title = node_title(n)
    if "知识库" in title or "RAG" in title:
        model["name"] = "\${RAG_LLM_MODEL}"
        model["provider"] = "\${RAG_LLM_PROVIDER}"
    elif "代码审计" in title or "补码再审" in title:
        model["name"] = "\${AUDIT_LLM_MODEL}"
        model["provider"] = "\${AUDIT_LLM_PROVIDER}"

# 校验补码链关键节点
titles = {node_title(n) for n in nodes}
required = {"是否点名补码", "HTTP 补码取码", "解析补码响应", "拼装补码再审提示", "补码再审大模型",
            "再审参数提取（16字段）", "组装严格JSON（补码后再审）", "参数提取器", "组装严格JSON"}
missing = sorted(required - titles)
if missing:
    raise SystemExit("supplement template missing nodes: " + ", ".join(missing))
if not any(node_type(n) == "knowledge-retrieval" for n in nodes):
    raise SystemExit("supplement template missing knowledge-retrieval after graft")
start = next((n for n in nodes if node_type(n) == "start"), None)
vars_ = ((start or {}).get("data") or {}).get("variables") or []
if not any(isinstance(v, dict) and v.get("variable") == "audit_token" for v in vars_):
    raise SystemExit("audit_token missing on start")

with open(out_path, "w", encoding="utf-8") as f:
    yaml.safe_dump(root, f, allow_unicode=True, sort_keys=False)
print("wrote", out_path)
print("nodes", len(nodes), "edges", len(edges))
`;
  const result = spawnSync('python3', ['-c', py], {
    input: JSON.stringify(payload),
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
  });
  if (result.status !== 0) {
    throw new Error(`EXPORT_DSL python failed: ${result.stderr || result.stdout}`);
  }
  console.log(result.stdout.trim());
}

async function exportSupplementTemplate(auth) {
  const outPath = process.env.EXPORT_OUT
    ? resolve(process.env.EXPORT_OUT)
    : DEFAULT_EXPORT_OUT;
  mkdirSync(dirname(outPath), { recursive: true });

  let exportYaml = null;
  try {
    const exported = await api(auth, `/console/api/apps/${APP}/export?include_secret=false`);
    exportYaml = typeof exported.data === 'string' ? exported.data : null;
  } catch (e) {
    console.warn('apps/export failed, will rely on draft graph:', e.message || e);
  }

  const draftWrap = await api(auth, `/console/api/apps/${APP}/workflows/draft`);
  const draft = draftWrap.graph ? draftWrap : draftWrap.data || draftWrap;
  if (!draft.graph) {
    throw new Error('unexpected draft shape for EXPORT_DSL');
  }
  // 确保草稿已含补码链再固化
  applyFlow(draft);
  validateFlow(draft);
  printDraftSummary(draft);

  buildSupplementTemplateYaml({
    exportYaml,
    draft,
    primaryTemplatePath: PRIMARY_TEMPLATE_PATH,
    outPath,
  });

  // 二次校验写出文件含占位符与 KR
  const written = readFileSync(outPath, 'utf8');
  for (const needle of [
    '${AUDIT_LLM_MODEL}',
    '${AUDIT_LLM_PROVIDER}',
    '${RAG_LLM_MODEL}',
    '${RAG_LLM_PROVIDER}',
    'knowledge-retrieval',
    '是否点名补码',
    'audit_token',
    '1788001000007',
  ]) {
    if (!written.includes(needle)) {
      throw new Error(`exported template missing: ${needle}`);
    }
  }
  console.log('EXPORT_DSL OK ->', outPath, '(no publish)');
  return outPath;
}

function buildOfflineFixtureDraft() {
  const peParams = Array.from({ length: 16 }, (_, i) => ({
    name: `field_${i}`,
    type: 'string',
    required: false,
    description: `fixture-${i}`,
  }));
  return {
    graph: {
      nodes: [
        {
          id: 'start-1',
          type: 'custom',
          position: { x: 0, y: 0 },
          data: {
            type: 'start',
            title: '用户输入',
            desc: '',
            variables: [],
          },
        },
        {
          id: 'llm-1',
          type: 'custom',
          position: { x: 300, y: 0 },
          data: {
            type: 'llm',
            title: '代码审计大模型',
            prompt_template: [{ role: 'system', text: '{{#sys.query#}}' }],
            memory: {
              query_prompt_template: '{{#sys.query#}}',
              role_prefix: { user: '', assistant: '' },
              window: { enabled: true, size: 50 },
            },
          },
        },
        {
          id: 'pe-1',
          type: 'custom',
          position: { x: 600, y: 0 },
          data: {
            type: 'parameter-extractor',
            title: '参数提取器',
            parameters: peParams,
            query: ['llm-1', 'text'],
          },
        },
        {
          id: 'code-1',
          type: 'custom',
          position: { x: 900, y: 0 },
          data: {
            type: 'code',
            title: '组装严格JSON',
            code_language: 'python3',
            code: 'def main(audit_text, field_0):\n  return {"json_text":"{}"}\n',
            variables: [
              { variable: 'audit_text', value_selector: ['llm-1', 'text'] },
              { variable: 'field_0', value_selector: ['pe-1', 'field_0'] },
            ],
            outputs: { json_text: { type: 'string', children: null } },
          },
        },
        {
          id: 'answer-1',
          type: 'custom',
          position: { x: 1200, y: 0 },
          data: {
            type: 'answer',
            title: '直接回复',
            answer: '{{#code-1.json_text#}}',
          },
        },
      ],
      edges: [
        edge('pe-1', 'source', 'code-1', 'parameter-extractor', 'code'),
        edge('code-1', 'source', 'answer-1', 'code', 'answer'),
      ],
    },
  };
}

async function main() {
  const outPath = new URL('./supplement-loop-plan.json', import.meta.url);
  writeFileSync(outPath, JSON.stringify(PLAN, null, 2));
  console.log(`wrote plan -> ${outPath.pathname}`);

  if (process.env.OFFLINE_VALIDATE === '1') {
    const draft = buildOfflineFixtureDraft();
    applyFlow(draft);
    validateFlow(draft);
    console.log('offline validateFlow OK');
    return;
  }

  if (process.env.VERIFY === '1') {
    const auth = await login();
    const draftWrap = await api(auth, `/console/api/apps/${APP}/workflows/draft`);
    const draft = draftWrap.graph ? draftWrap : draftWrap.data || draftWrap;
    printDraftSummary(draft);
    validateFlow(draft);
    console.log('live draft validateFlow OK');
    return;
  }

  if (EXPORT_DSL) {
    const auth = await login();
    await exportSupplementTemplate(auth);
    return;
  }

  if (!APPLY) {
    console.log('dry-run only (set APPLY=1 to patch draft, EXPORT_DSL=1 to freeze backup template, OFFLINE_VALIDATE=1 / VERIFY=1 for checks). Nodes planned:', NEW_IDS);
    return;
  }

  const auth = await login();
  const draftWrap = await api(auth, `/console/api/apps/${APP}/workflows/draft`);
  const draft = draftWrap.graph ? draftWrap : draftWrap.data || draftWrap;
  if (!draft.graph) {
    throw new Error('unexpected draft shape: ' + JSON.stringify(draft).slice(0, 300));
  }

  applyFlow(draft);
  validateFlow(draft);

  const hash = draft.hash || draft.graph?.hash;
  await api(auth, `/console/api/apps/${APP}/workflows/draft`, {
    method: 'POST',
    body: {
      graph: draft.graph,
      features: draft.features,
      hash,
      environment_variables: draft.environment_variables || [],
      conversation_variables: draft.conversation_variables || [],
    },
  });
  console.log('draft patched: added audit_token and supplement loop nodes (no publish).');
  const verifyWrap = await api(auth, `/console/api/apps/${APP}/workflows/draft`);
  const verify = verifyWrap.graph ? verifyWrap : verifyWrap.data || verifyWrap;
  printDraftSummary(verify);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
