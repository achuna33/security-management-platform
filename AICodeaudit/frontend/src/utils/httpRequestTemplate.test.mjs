import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildHttpRequestTemplates,
  formatHttpRequestDownload,
  httpRequestTemplateFilename,
} from './httpRequestTemplate.ts';

test('missing evidence yields explicit placeholders without guessing from descriptions or filenames', () => {
  const record = { id: 1, description: 'POST /admin', filePath: '/user/delete', callGraph: '{bad' };
  const [template] = buildHttpRequestTemplates(record);
  assert.equal(template.source, 'placeholder');
  assert.equal(template.method, '{{method}}');
  assert.equal(template.path, '{{request_path}}');
  assert.equal(template.requestText, '{{method}} {{request_path}} HTTP/1.1\r\nHost: {{host}}\r\nAccept: */*\r\n\r\n');
  assert.deepEqual(template.missingFields, ['host', 'method', 'request_path']);
  assert.match(formatHttpRequestDownload(record, template), /未验证/);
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
    const [template] = buildHttpRequestTemplates({ id: 6, entryReach: [{ routeUri: uri, routeHttpMethod: 'GET' }] });
    assert.equal(template.source, 'placeholder');
    assert.equal(template.requestText.includes('example.test'), false);
    assert.equal(template.requestText.includes('secret'), false);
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

test('literal and encoded request splitting characters produce placeholders', () => {
  for (const uri of ['/users\r\nHost: attacker', '/users\nX-Test: value', '/users%0d%0aHost:evil',
    '/users%250d%250a', '/users\u0000', '/users\u2028', '/users\\admin', '/users bad']) {
    const [template] = buildHttpRequestTemplates({ id: 7, entryReach: [{ routeUri: uri, routeHttpMethod: 'GET' }] });
    assert.equal(template.source, 'placeholder', uri);
  }
  const [method] = buildHttpRequestTemplates({ id: 7, entryReach: [{ routeUri: '/users', routeHttpMethod: 'GET\r\nX-Test: bad' }] });
  assert.equal(method.method, '{{method}}');
  assert.equal(method.requestText.includes('X-Test'), false);
});

test('evidence size and template count are bounded', () => {
  assert.equal(buildHttpRequestTemplates({ id: 8, callGraph: ' '.repeat(128_001) }).length, 1);
  const [long] = buildHttpRequestTemplates({ id: 8, entryReach: [{ routeUri: '/' + 'a'.repeat(2048), routeHttpMethod: 'GET' }] });
  assert.equal(long.source, 'placeholder');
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
