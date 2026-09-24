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
