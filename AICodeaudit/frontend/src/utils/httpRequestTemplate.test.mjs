import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildHttpRequestTemplates,
  formatHttpRequestDownload,
  httpRequestStatusNote,
  httpRequestTemplateFilename,
} from './httpRequestTemplate.ts';

test('missing evidence yields no template instead of guessing from descriptions or filenames', () => {
  // 既无请求包也无路由事实：返回空，面板按状态说明原因——不再兜一条「方法+路径」双占位的空模板
  const record = { id: 1, description: 'POST /admin', filePath: '/user/delete', callGraph: '{bad' };
  assert.deepEqual(buildHttpRequestTemplates(record), []);
  assert.equal(httpRequestStatusNote(record), null, '状态码未下发时不臆造原因');
});

test('HTTP_REQUEST_STATUS_NOTES covers every backend status code that explains a missing packet', () => {
  // 与后端 HttpRequestStatusCodes 一一对应；新增取值须同步
  const codes = ['ABSENT_ONE_STAGE', 'ABSENT_DEEP_FAILED', 'ABSENT_DEEP_NOT_BYPASSABLE', 'ABSENT_DEEP_NEEDS_REVIEW',
    'ABSENT_POC_MISSING', 'ABSENT_SCOPE_AUDIT', 'ABSENT_MODEL_EMPTY', 'ABSENT_NO_RESULT', 'NOT_CONFIRMED',
    'REVIEW_PENDING', 'NOT_AUDITED'];
  for (const code of codes) {
    const note = httpRequestStatusNote({ id: 1, httpRequestStatus: code });
    assert.match(note, /^未产出请求包：.+。$/, code);
    assert.doesNotMatch(note, /\{\{/, '原因说明里不得出现占位符');
  }
  // 有包 / 状态码未知：不出原因说明
  assert.equal(httpRequestStatusNote({ id: 1 }), null);
  assert.equal(httpRequestStatusNote({ id: 1, httpRequestStatus: 'PACKET_AI' }), null);
  assert.equal(httpRequestStatusNote({ id: 1, httpRequestStatus: 'PACKET_PATROL_DEEP' }), null);
  assert.equal(httpRequestStatusNote({ id: 1, httpRequestStatus: 'SOME_FUTURE_CODE' }), '未产出请求包：没有请求包，后端也没有给出原因说明。');
  assert.equal(httpRequestStatusNote({ id: 1, httpRequestStatus: 'ABSENT_ONE_STAGE',
    httpRequests: [{ raw: 'POST /x HTTP/1.1\r\nHost: h\r\n\r\n' }] }), null, '有请求包时不解释「为什么没有」');
});

test('entry inventory route evidence backs an unverified route template', () => {
  // 引擎没有产出 entryReach（Java / 巡检 / 范围审计），后端按入口清单解析出的路由事实兜底
  const record = {
    id: 160274,
    httpRequestStatus: 'ABSENT_ONE_STAGE',
    routeEvidence: [{ routeUri: '/api/member/address/{id}', routeHttpMethod: 'DELETE', routeSource: 'entry-inventory',
      entryLogicalId: 'src/ReceiverAddressController.java#remove' }],
  };
  const [template] = buildHttpRequestTemplates(record);
  assert.equal(template.source, 'route-evidence');
  assert.equal(template.method, 'DELETE');
  assert.equal(template.path, '/api/member/address/{{id}}');
  assert.equal(template.requestText, 'DELETE /api/member/address/{{id}} HTTP/1.1\r\nHost: {{host}}\r\nAccept: */*\r\n\r\n');
  assert.equal(template.entryLogicalId, 'src/ReceiverAddressController.java#remove');
  assert.match(httpRequestStatusNote(record), /一审确认为漏洞/);
  const download = formatHttpRequestDownload(record, template);
  assert.match(download, /未验证/);
  assert.match(download, /入口路由（未验证模板）/);

  // 与引擎可达链合并去重；AI 请求包仍然优先
  const route = { routeUri: '/users', routeHttpMethod: 'GET' };
  const combined = buildHttpRequestTemplates({ id: 2, entryReach: [route], routeEvidence: [route,
    { routeUri: '/users', routeHttpMethod: 'POST' }] });
  assert.deepEqual(combined.map(item => item.method), ['GET', 'POST']);
  const [packet] = buildHttpRequestTemplates({ id: 2, routeEvidence: [{ routeUri: '/users', routeHttpMethod: 'GET' }],
    httpRequests: [{ raw: 'POST /users HTTP/1.1\r\nHost: h\r\n\r\n' }] });
  assert.equal(packet.source, 'ai-packet');
});

test('AI supplied raw packets take precedence over route templates and stay unverified', () => {
  const record = {
    id: 101,
    entryReach: [{ routeUri: '/route-template', routeHttpMethod: 'GET' }],
    httpRequests: [{ raw: 'POST /users/1 HTTP/1.1\r\nHost: target.invalid\r\nContent-Length: 0\r\n\r\n' }],
  };
  const [template] = buildHttpRequestTemplates(record);
  assert.equal(template.source, 'ai-packet');
  assert.equal(template.method, 'POST');
  assert.equal(template.path, '/users/1');
  assert.match(formatHttpRequestDownload(record, template), /AI 提供的 HTTP 请求包/);
  assert.ok(formatHttpRequestDownload(record, template).endsWith(template.requestText));
});

test('AVUL-SAST-00022004: packets flagged entryMismatch surface the expected route and download warning', () => {
  const record = {
    id: 22004,
    httpRequests: [{
      raw: 'POST /api/resource/file/upload HTTP/1.1\r\nHost: {{host}}\r\n\r\n',
      entryMismatch: true,
      expectedEntryRoute: 'POST /api/resource/file/avatar（avatar）',
    }],
  };
  const [template] = buildHttpRequestTemplates(record);
  assert.equal(template.source, 'ai-packet');
  assert.equal(template.entryMismatch, true);
  assert.equal(template.expectedEntryRoute, 'POST /api/resource/file/avatar（avatar）');
  const download = formatHttpRequestDownload(record, template);
  assert.match(download, /与入口清单权威路由不一致/);
  assert.match(download, /POST \/api\/resource\/file\/avatar/);

  // 未打标报文不受影响；畸形 expectedEntryRoute（控制字符/超长）被丢弃但保留 mismatch 标记
  const clean = buildHttpRequestTemplates({
    id: 22005, httpRequests: [{ raw: 'POST /api/resource/file/avatar HTTP/1.1\r\nHost: h\r\n\r\n' }],
  })[0];
  assert.equal(clean.entryMismatch, undefined);
  const hostile = buildHttpRequestTemplates({
    id: 22006,
    httpRequests: [{ raw: 'POST /x HTTP/1.1\r\nHost: h\r\n\r\n', entryMismatch: true, expectedEntryRoute: 'bad\u0000route' }],
  })[0];
  assert.equal(hostile.entryMismatch, true);
  assert.equal(hostile.expectedEntryRoute, undefined);
});

test('AVUL-SAST-00022004 params: paramMismatch packets surface expected params and download warning', () => {
  const record = {
    id: 22007,
    httpRequests: [{
      raw: 'POST /api/resource/file/avatar HTTP/1.1\r\nHost: {{host}}\r\n'
        + 'Content-Type: multipart/form-data; boundary=----X\r\n\r\n'
        + '------X\r\nContent-Disposition: form-data; name="scene"\r\n\r\n../../../tmp/pwn\r\n------X--',
      paramMismatch: true,
      expectedParams: 'file',
    }],
  };
  const [template] = buildHttpRequestTemplates(record);
  assert.equal(template.source, 'ai-packet');
  assert.equal(template.entryMismatch, undefined, '路径正确不带路由标记');
  assert.equal(template.paramMismatch, true);
  assert.equal(template.expectedParams, 'file');
  const download = formatHttpRequestDownload(record, template);
  assert.match(download, /参数名与入口形参不一致/);
  assert.match(download, /入口参数：file/);
  // 畸形 expectedParams 被丢弃但保留 paramMismatch 标记
  const hostile = buildHttpRequestTemplates({
    id: 22008,
    httpRequests: [{ raw: 'POST /x HTTP/1.1\r\nHost: h\r\n\r\n', paramMismatch: true, expectedParams: 'bad\u0000param' }],
  })[0];
  assert.equal(hostile.paramMismatch, true);
  assert.equal(hostile.expectedParams, undefined);
});

test('multi-path provenance: pathId/pathKey/derivedFromRepresentative surface as labels and download notes', () => {
  const record = {
    id: 22009,
    httpRequests: [
      { raw: 'POST /export HTTP/1.1\r\nHost: h\r\n\r\n', pathId: 102, pathKey: 'a->b' },
      { raw: 'POST /avatar HTTP/1.1\r\nHost: h\r\n\r\n', pathId: 101, pathKey: 'c->d' },
      { raw: 'POST /rep HTTP/1.1\r\nHost: h\r\n\r\n', pathId: 9904, pathKey: 'e->f', derivedFromRepresentative: true },
    ],
  };
  const templates = buildHttpRequestTemplates(record);
  assert.equal(templates.length, 3);
  assert.match(templates[0].label, /POST \/export · 路径#1$/);
  assert.match(templates[1].label, /POST \/avatar · 路径#2$/);
  assert.match(templates[2].label, /POST \/rep · 路径#3（代表）$/);
  assert.equal(templates[0].pathId, 102);
  assert.equal(templates[0].pathKey, 'a->b', 'pathKey 透传——面板侧栏联动钥匙');
  assert.equal(templates[1].pathKey, 'c->d');
  assert.equal(templates[2].derivedFromRepresentative, true);
  // 畸形 pathKey（控制字符/超长）被丢弃，pathId 标注不受影响
  const hostile = buildHttpRequestTemplates({
    id: 22011,
    httpRequests: [{ raw: 'POST /x HTTP/1.1\r\nHost: h\r\n\r\n', pathId: 1, pathKey: 'bad\u0000key' }],
  })[0];
  assert.equal(hostile.pathId, 1);
  assert.equal(hostile.pathKey, undefined);
  const download = formatHttpRequestDownload(record, templates[0]);
  assert.match(download, /# 路径归属：多路径之一/);
  const repDownload = formatHttpRequestDownload(record, templates[2]);
  assert.match(repDownload, /# 路径归属：组会话代表路径补收/);
  // 无 pathId 的包不带路径后缀（单路径/顶层 poc 现行为不变）
  const plain = buildHttpRequestTemplates({
    id: 22010, httpRequests: [{ raw: 'POST /plain HTTP/1.1\r\nHost: h\r\n\r\n' }],
  })[0];
  assert.equal(plain.label, 'POST /plain');
  assert.equal(plain.pathId, undefined);
  assert.equal(plain.pathKey, undefined);
});

test('explicit entryReach and callGraph.entryReach routes are combined and deduplicated', () => {
  const route = { routeUri: '/users', routeHttpMethod: 'GET', entryLogicalId: 'Controller.list' };
  const record = { id: 2, entryReach: [route], callGraph: JSON.stringify({ entryReach: [route,
    { routeUri: '/users', routeHttpMethod: 'POST' }], description: '/not-evidence' }) };
  const templates = buildHttpRequestTemplates(record);
  assert.equal(templates.length, 2);
  assert.deepEqual(templates.map(item => item.method), ['GET', 'POST']);
  assert.equal(templates[0].entryLogicalId, 'Controller.list');
  assert.ok(templates.every(item => item.source === 'route-evidence'));
});

test('multiple explicit methods remain separate and ANY or unknown never turns into GET', () => {
  const templates = buildHttpRequestTemplates({ id: 3, entryReach: [
    { routeUri: '/items', routeHttpMethod: '[GET, POST, GET]' },
    { routeUri: '/items', routeHttpMethod: ['ANY', 'PATCH'] },
    { routeUri: '/unknown', routeHttpMethod: 'CUSTOM' },
    { routeUri: '/missing' },
  ] });
  assert.deepEqual(templates.map(item => item.method), ['GET', 'POST', '{{method}}', 'PATCH', '{{method}}', '{{method}}']);
  for (const template of templates.filter(item => item.method === '{{method}}')) {
    assert.ok(template.missingFields.includes('method'));
  }
});

test('common path parameter syntaxes become fillable placeholders', () => {
  for (const [path, expected] of [
    ['/users/{id}', '/users/{{id}}'],
    ['/users/{id:\\d+}', '/users/{{id}}'],
    ['/users/:id', '/users/{{id}}'],
    ['/users/:id?', '/users/{{id}}'],
    ['/users/<int:id>', '/users/{{id}}'],
    ['/files/**', '/files/{{path}}'],
    ['/users/{{id}}', '/users/{{id}}'],
  ]) {
    const [template] = buildHttpRequestTemplates({ id: 4, entryReach: [{ routeUri: path, routeHttpMethod: 'GET' }] });
    assert.equal(template.path, expected, path);
    assert.ok(template.missingFields.some(field => field.startsWith('path.')), path);
  }
});

test('valid percent-encoded Unicode route paths remain usable evidence', () => {
  const path = '/%E6%96%87%E6%A1%A3/%E6%9F%A5%E8%AF%A2';
  const [template] = buildHttpRequestTemplates({ id: 14, entryReach: [{ routeUri: path, routeHttpMethod: 'GET' }] });
  assert.equal(template.source, 'route-evidence');
  assert.equal(template.path, path);
  assert.deepEqual(template.missingFields, ['host']);
});

test('query values are always discarded including tokens and existing literal defaults', () => {
  const [template] = buildHttpRequestTemplates({ id: 5, entryReach: [{
    routeUri: '/users/:id?token=private-token&limit=100&password=secret-password&filter.name=Alice#secret-fragment',
    routeHttpMethod: 'POST',
  }] });
  assert.equal(template.path, '/users/{{id}}?token={{query_token}}&limit={{query_limit}}&password={{query_password}}&filter.name={{query_filter_name}}');
  for (const value of ['private-token', '100', 'secret-password', 'Alice', 'secret-fragment', 'Authorization:', 'Cookie:']) {
    assert.equal(template.requestText.includes(value), false, value);
  }
  assert.deepEqual(template.requestText.split('\r\n').slice(1), ['Host: {{host}}', 'Accept: */*', '', '']);
});

test('absolute URLs never carry an external host or embedded credentials into a request', () => {
  for (const uri of ['https://user:secret@example.test/users?token=secret', '//example.test/users', 'http://example.test']) {
    const templates = buildHttpRequestTemplates({ id: 6, entryReach: [{ routeUri: uri, routeHttpMethod: 'GET' }] });
    assert.deepEqual(templates, [], `${uri}: 绝对地址 / 协议相对地址不产出任何模板`);
  }
});

test('query values resembling path variables never leak into missing field metadata or downloads', () => {
  const record = { id: 13, entryReach: [{
    routeUri: '/users/:id?token={private_value}&password=:private_password&key=<private_key>', routeHttpMethod: 'GET',
  }] };
  const [template] = buildHttpRequestTemplates(record);
  assert.deepEqual(template.missingFields, ['host', 'path.id', 'query.token', 'query.password', 'query.key']);
  assert.equal(JSON.stringify(template).includes('private_'), false);
  assert.equal(formatHttpRequestDownload(record, template).includes('private_'), false);
});

test('literal and encoded request splitting characters produce no template', () => {
  for (const uri of ['/users\r\nHost: attacker', '/users\nX-Test: value', '/users%0d%0aHost:evil',
    '/users%250d%250a', '/users\u0000', '/users\u2028', '/users\\admin', '/users bad']) {
    assert.deepEqual(buildHttpRequestTemplates({ id: 7, entryReach: [{ routeUri: uri, routeHttpMethod: 'GET' }] }), [], uri);
  }
  const [method] = buildHttpRequestTemplates({ id: 7, entryReach: [{ routeUri: '/users', routeHttpMethod: 'GET\r\nX-Test: bad' }] });
  assert.equal(method.method, '{{method}}');
  assert.equal(method.requestText.includes('X-Test'), false);
});

test('evidence size and template count are bounded', () => {
  assert.equal(buildHttpRequestTemplates({ id: 8, callGraph: ' '.repeat(128_001) }).length, 0);
  assert.deepEqual(buildHttpRequestTemplates({ id: 8,
    entryReach: [{ routeUri: '/' + 'a'.repeat(2048), routeHttpMethod: 'GET' }] }), []);
  const templates = buildHttpRequestTemplates({ id: 8, entryReach: Array.from({ length: 200 }, (_, i) => ({
    routeUri: '/route/' + i, routeHttpMethod: 'GET,POST,PUT,DELETE',
  })) });
  assert.equal(templates.length, 32);
  assert.ok(templates.every(item => item.requestText.length < 4200));
});

test('each vulnerability owns its templates and downloads cannot mix records', () => {
  const evidence = [{ routeUri: '/users/:id', routeHttpMethod: 'GET' }];
  const first = { id: 10, vulnNo: 'VULN-10', entryReach: evidence };
  const second = { id: 11, vulnNo: 'VULN-11', entryReach: evidence };
  const [a] = buildHttpRequestTemplates(first);
  const [b] = buildHttpRequestTemplates(second);
  assert.notEqual(a.id, b.id);
  assert.notEqual(httpRequestTemplateFilename(first, a), httpRequestTemplateFilename(second, b));
  assert.throws(() => formatHttpRequestDownload(second, a), /不匹配/);
  assert.throws(() => formatHttpRequestDownload(first, { ...a, requestText: 'changed' }), /不匹配/);
  const text = formatHttpRequestDownload(first, a);
  assert.match(text, /未验证/);
  assert.match(text, /待填写\/确认：host, path.id/);
  assert.ok(text.endsWith(a.requestText));
});

test('download names remain safe with hostile or empty identifiers', () => {
  for (const record of [{ id: '../a\r\n', vulnNo: '../../secret:file\0' }, { id: 12, vulnNo: '漏洞/编号' }]) {
    const filename = httpRequestTemplateFilename(record);
    assert.match(filename, /^[A-Za-z0-9_-]+\.http$/);
    assert.ok(filename.length < 100);
  }
});

test('double-escaped AI packets render with real newlines and a parsed request line', () => {
  // 模型把整条报文二次转义（无真实换行、字面 \n 与 \"）：还原换行/引号，
  // 请求行恢复解析（method/path 正确，而非回退「HTTP 请求 1」标签）。
  const record = {
    id: 301,
    httpRequests: [{
      raw: 'POST /api/resource/file/avatar HTTP/1.1\\n'
        + 'Host: {{host}}\\n'
        + 'Content-Type: multipart/form-data; boundary=----acmeboundary\\n'
        + 'Cookie: [REDACTED]\\n'
        + '------acmeboundary\\n'
        + 'Content-Disposition: form-data; name=\\"file\\"; filename=\\"x.jsp\\"\\n'
        + '\\n'
        + 'poc-body\\n'
        + '------acmeboundary--\\n',
    }],
  };
  const [template] = buildHttpRequestTemplates(record);
  assert.equal(template.source, 'ai-packet');
  assert.equal(template.method, 'POST');
  assert.equal(template.path, '/api/resource/file/avatar');
  assert.match(template.label, /^POST \/api\/resource\/file\/avatar/);
  const lines = template.requestText.split(/\r?\n/);
  assert.equal(lines[0], 'POST /api/resource/file/avatar HTTP/1.1');
  assert.ok(lines.includes('Host: {{host}}'));
  assert.ok(template.requestText.includes('name="file"; filename="x.jsp"'));
  // 下载文件同样携带修复后的报文
  assert.ok(formatHttpRequestDownload(record, template).endsWith(template.requestText));
});

test('packets that already contain real newlines keep literal body escapes intact', () => {
  // 混合形态：报文已有真实换行，JSON body 里的字面 \n 是合法转义，不得还原
  const record = {
    id: 302,
    httpRequests: [{ raw: 'POST /api/x HTTP/1.1\r\nHost: target.invalid\r\n\r\n{"pattern":"a\\nb"}' }],
  };
  const [template] = buildHttpRequestTemplates(record);
  assert.ok(template.requestText.includes('{"pattern":"a\\nb"}'));
});

test('patrol deep audit packets carry origin, normalization note and result pointer', () => {
  // 巡检深审 pocRequest 由后端查询期派生：来源可辨、补全了什么如实标注
  const record = {
    id: 160264,
    httpRequestStatus: 'PACKET_PATROL_DEEP',
    httpRequests: [{
      raw: 'POST /api/admin/orders/close?id=1 HTTP/1.1\r\nHost: {{host}}\r\nAuthorization: [REDACTED]\r\n',
      origin: 'patrol-deep', normalized: ['version', 'host', 'crlf'], patrolResultId: 4557,
    }],
  };
  const [template] = buildHttpRequestTemplates(record);
  assert.equal(template.source, 'ai-packet');
  assert.equal(template.origin, 'patrol-deep');
  assert.deepEqual(template.normalized, ['version', 'host', 'crlf']);
  assert.equal(template.patrolResultId, 4557);
  assert.equal(template.method, 'POST');
  assert.equal(template.path, '/api/admin/orders/close?id=1');
  assert.equal(httpRequestStatusNote(record), null, '有请求包不出原因说明');
  const download = formatHttpRequestDownload(record, template);
  assert.match(download, /入口巡检深审输出（未验证）/);
  assert.match(download, /平台补全（仅补形态，不改内容）：HTTP 版本、Host 占位、CRLF 换行/);
});

test('merged-secondary packets name the row they came from', () => {
  // 主行结论由被合并行传播而来：包跟着结论走，并标明来源行
  const record = {
    id: 160259,
    httpRequests: [{ raw: 'POST /a HTTP/1.1\r\nHost: h\r\n\r\n', origin: 'merged-secondary', sourceVulnerabilityId: 160264 }],
  };
  const [template] = buildHttpRequestTemplates(record);
  assert.equal(template.origin, 'merged-secondary');
  assert.equal(template.sourceVulnerabilityId, 160264);
  assert.equal(template.normalized, undefined, '未补全就不带该字段');
  assert.match(formatHttpRequestDownload(record, template), /同入口合并行 #160264 的审计输出（未验证）/);
});

test('packet origin passthrough is an allow-list', () => {
  // 未登记的来源、越界的补全项、非数字指针一律丢弃，不进入模板
  const [template] = buildHttpRequestTemplates({ id: 3, httpRequests: [{
    raw: 'POST /x HTTP/1.1\r\nHost: h\r\n\r\n', origin: 'whatever', normalized: ['not-an-adjustment', 42],
    sourceVulnerabilityId: '12', patrolResultId: Number.NaN,
  }] });
  assert.equal(template.origin, undefined);
  assert.equal(template.normalized, undefined, '越界项全部滤掉后不带该字段（而不是空数组）');
  assert.equal(template.sourceVulnerabilityId, undefined);
  assert.equal(template.patrolResultId, undefined);
  // 混合输入只留合法项
  const [mixed] = buildHttpRequestTemplates({ id: 4, httpRequests: [{
    raw: 'POST /x HTTP/1.1\r\nHost: h\r\n\r\n', normalized: ['version', 'bogus'],
  }] });
  assert.deepEqual(mixed.normalized, ['version']);
});
