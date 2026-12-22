import { describe, expect, it } from 'vitest';
import {
  buildRelationGraph,
  describeGraphNode,
  fitMiddle,
  fitTail,
  kindOfLabel,
  layoutRelationGraph,
  neighborhoodOf,
  prettifyJvmSignature,
  relationGraphBounds,
  RELATION_NODE_HEIGHT,
  RELATION_NODE_WIDTH,
} from './relationGraphModel';

const method = (id: string, className: string, name: string, signature: string) => ({
  id,
  labels: ['Method'],
  name,
  properties: { id: `${id}\u001f${className}.${name}${signature}`, logicalId: `${className}.${name}${signature}`, name, className, signature, projectId: 71 },
});

describe('prettifyJvmSignature', () => {
  it('把 JVM 描述符转成可读签名', () => {
    expect(prettifyJvmSignature('(Lorg/opengis/feature/Attribute;)')).toBe('(Attribute)');
    expect(prettifyJvmSignature('(ILjava/lang/String;[I)V')).toBe('(int, String, int[])');
    expect(prettifyJvmSignature('()Ljava/util/Map$Entry;')).toBe('(): Map.Entry');
    expect(prettifyJvmSignature('([[ZJ)')).toBe('(boolean[][], long)');
  });

  it('非描述符或残缺描述符原样返回', () => {
    expect(prettifyJvmSignature('')).toBe('');
    expect(prettifyJvmSignature('show')).toBe('show');
    expect(prettifyJvmSignature('(Ljava/lang/String')).toBe('(Ljava/lang/String');
    expect(prettifyJvmSignature('(X)')).toBe('(X)');
  });
});

describe('fitMiddle', () => {
  it('短文本不动，长标题保留首尾', () => {
    expect(fitMiddle('abc', 5)).toBe('abc');
    expect(fitMiddle('getCaseInsensitiveMapByName', 22)).toBe('getCaseIns…veMapByName');
    expect(fitMiddle('abcdefghijklmnop', 1)).toBe('abcdefghijklmnop');
  });
});

describe('fitTail', () => {
  it('短文本不动；长类名丢掉开头包名并对齐到分隔符', () => {
    expect(fitTail('java.util.Map', 30)).toBe('java.util.Map');
    expect(fitTail('org.geoserver.ows.util.CaseInsensitiveMap', 30)).toBe('…ows.util.CaseInsensitiveMap');
    // 断点落在半截包名上时，对齐到下一个分隔符之后
    expect(fitTail('org.geoserver.ows.util.CaseInsensitiveMap', 26)).toBe('…util.CaseInsensitiveMap');
    // 前一个分隔符处尾部装不下，就退而取下一个分隔符之后：只留文件名
    expect(fitTail('app/Http/Controllers/UserController.php', 30)).toBe('…UserController.php');
    // 附近没有可对齐的分隔符时按长度硬截
    expect(fitTail('abcdefghijklmnopqrstuvwxyz0123456789', 16)).toBe('…vwxyz0123456789');
  });

  it('断点附近没有分隔符就直接截断', () => {
    expect(fitTail('abcdefghijklmnopqrstuvwxyz0123456789', 11)).toBe('…0123456789');
  });
});

describe('describeGraphNode', () => {
  it('Java 方法：标题取方法名，副标题取类名，签 名可读化', () => {
    const desc = describeGraphNode(method('1', 'java.util.Map', 'get', '(Ljava/lang/Object;)'), '1');
    expect(desc.kind).toBe('method');
    expect(desc.title).toBe('get');
    expect(desc.subtitle).toBe('java.util.Map');
    expect(desc.detail).toBe('(Object)');
  });

  it('PHP logicalId：# 前是文件、# 后是成员', () => {
    const desc = describeGraphNode(
      { id: 'a', labels: ['Method'], properties: { logicalId: 'php:app/Http/Controllers/UserController.php#UserController::show' } },
      'a',
    );
    expect(desc.title).toBe('UserController::show');
    expect(desc.fullSubtitle).toBe('app/Http/Controllers/UserController.php');
  });

  it('长类名中间省略，完整值保留在 fullSubtitle', () => {
    const desc = describeGraphNode(method('2', 'org.geoserver.ows.util.caseinsensitivemaplongname', 'get', '()'), '2');
    // 类名本身装得下、包名前缀装不下：只留类名
    expect(desc.subtitle).toBe('…caseinsensitivemaplongname');
    expect(desc.subtitle!.length).toBeLessThanOrEqual(30);
    expect(desc.fullSubtitle).toBe('org.geoserver.ows.util.caseinsensitivemaplongname');
  });

  it('路由节点：URI 作标题，方法与框架作副标题', () => {
    const desc = describeGraphNode(
      { id: 'r', labels: ['PhpRoute'], properties: { uri: '/users/{id}', httpMethod: 'GET', framework: 'laravel' } },
      'r',
    );
    expect(desc.kind).toBe('route');
    expect(desc.title).toBe('/users/{id}');
    expect(desc.subtitle).toBe('GET · laravel');
  });

  it('无属性节点回退到 id，不抛错', () => {
    const desc = describeGraphNode({ id: 9, labels: ['Whatever'] }, '9');
    expect(desc.kind).toBe('node');
    expect(desc.title).toBe('9');
    expect(desc.subtitle).toBe('Whatever');
    expect(kindOfLabel('PhpFile')).toBe('file');
  });
});

const javaRows = [
  { a: method('10', 'org.acme.A', 'run', '()'), r: { id: '500', type: 'CALLS', startNodeId: '10', endNodeId: '11', properties: {} }, b: method('11', 'org.acme.B', 'work', '(I)'), relationship: 'a->b' },
  { a: method('11', 'org.acme.B', 'work', '(I)'), r: { id: '501', type: 'CALLS', startNodeId: '11', endNodeId: '12', properties: { polymorphic: true } }, b: method('12', 'org.acme.C', 'save', '()'), relationship: 'a->b' },
  // 两端节点未出现在结果里的关系应被丢弃
  { r: { id: '502', type: 'CALLS', startNodeId: '11', endNodeId: 'missing', properties: {} } },
];

describe('buildRelationGraph', () => {
  it('节点去重、关系连边、度数统计正确', () => {
    const model = buildRelationGraph(javaRows);
    expect(model.nodes.map((n) => n.id)).toEqual(['n-10', 'n-11', 'n-12']);
    expect(model.edges.map((e) => e.id)).toEqual(['e-500', 'e-501']);
    const byId = new Map(model.nodes.map((n) => [n.id, n]));
    expect(byId.get('n-11')!.data.fanIn).toBe(1);
    expect(byId.get('n-11')!.data.fanOut).toBe(1);
    expect(byId.get('n-12')!.data.fanOut).toBe(0);
    expect(model.nodeKinds.get('method')).toBe(3);
    expect(model.edgeTypes.get('CALLS')!.count).toBe(2);
  });

  it('多态备选边标记为 alternate，主边为 calls', () => {
    const { edges } = buildRelationGraph(javaRows);
    expect(edges[0].data!.category).toBe('calls');
    expect(edges[0].data!.label).toBe('调用');
    expect(edges[1].data!.category).toBe('alternate');
    expect(edges[1].data!.flags).toEqual(['多态']);
  });

  it('聚合边显示多态目标数，节点高度按行数递增', () => {
    const rows = [
      { m: method('1', 'A', 'a', '()'), r: { id: '1', type: 'CALLS', startNodeId: '1', endNodeId: '2', properties: { aggregated: true, targetsCount: 4 } }, n: method('2', 'B', 'b', '(I)Ljava/lang/String;') },
    ];
    const model = buildRelationGraph(rows);
    expect(model.edges[0].data!.label).toBe('多态 ×4');
    expect(model.edges[0].data!.flags).toEqual(['聚合']);
    // a 的空签名 "()" 不占行 → 两行卡片；b 有可读签名 → 三行卡片
    expect(model.nodes[0].data.detail).toBeUndefined();
    expect(model.nodes[1].data.detail).toBe('(int): String');
    expect(model.nodes[0].height).toBe(RELATION_NODE_HEIGHT.sub);
    expect(model.nodes[1].height).toBe(RELATION_NODE_HEIGHT.full);
    expect(model.nodes[0].width).toBe(RELATION_NODE_WIDTH);
  });

  it('非数组输入得到空模型', () => {
    const model = buildRelationGraph(null);
    expect(model.nodes).toHaveLength(0);
    expect(model.edges).toHaveLength(0);
  });

  it('路径查询返回的 nodes(p) / relationships(p) 数组会被展开识别', () => {
    const rows = [
      {
        ns: [method('1', 'A', 'a', '()'), method('2', 'B', 'b', '()')],
        rs: [{ id: '9', type: 'CALLS', startNodeId: '1', endNodeId: '2', properties: {} }],
      },
      { ns: [method('2', 'B', 'b', '()'), method('3', 'C', 'c', '()')], rs: [{ id: '10', type: 'CALLS', startNodeId: '2', endNodeId: '3', properties: {} }] },
    ];
    const model = buildRelationGraph(rows);
    expect(model.nodes.map((n) => n.id)).toEqual(['n-1', 'n-2', 'n-3']);
    expect(model.edges.map((e) => e.id)).toEqual(['e-9', 'e-10']);
  });

  it('旧版 node<id> 占位写法也能成节点', () => {
    const model = buildRelationGraph([{ other: 'node<77>' }]);
    expect(model.nodes).toHaveLength(1);
    expect(model.nodes[0].id).toBe('n-77');
  });
});

describe('layoutRelationGraph', () => {
  const model = buildRelationGraph(javaRows);

  it('左→右布局：调用方在被调用方左侧，节点互不重叠', () => {
    const laid = layoutRelationGraph(model.nodes, model.edges, 'LR');
    const pos = new Map(laid.map((n) => [n.id, n.position]));
    expect(pos.get('n-10')!.x).toBeLessThan(pos.get('n-11')!.x);
    expect(pos.get('n-11')!.x).toBeLessThan(pos.get('n-12')!.x);
    laid.forEach((a, i) => laid.slice(i + 1).forEach((b) => {
      const overlapX = a.position.x < b.position.x + b.width! && b.position.x < a.position.x + a.width!;
      const overlapY = a.position.y < b.position.y + b.height! && b.position.y < a.position.y + a.height!;
      expect(overlapX && overlapY).toBe(false);
    }));
  });

  it('上→下布局：调用方在被调用方上方', () => {
    const laid = layoutRelationGraph(model.nodes, model.edges, 'TB');
    const pos = new Map(laid.map((n) => [n.id, n.position]));
    expect(pos.get('n-10')!.y).toBeLessThan(pos.get('n-11')!.y);
  });

  it('无边节点排成网格并放在主图下方', () => {
    const withOrphan = buildRelationGraph([
      ...javaRows,
      { m: method('99', 'org.acme.Lone', 'alone', '()') },
    ]);
    const laid = layoutRelationGraph(withOrphan.nodes, withOrphan.edges, 'LR');
    const orphan = laid.find((n) => n.id === 'n-99')!;
    const lowestConnected = Math.max(...laid.filter((n) => n.id !== 'n-99').map((n) => n.position.y + n.height!));
    expect(orphan.position.y).toBeGreaterThan(lowestConnected);
  });

  it('扇出图：过长的层折成多列，整体不再是一条细长带', () => {
    const rows = Array.from({ length: 30 }, (_, i) => ({
      a: method('0', 'A', 'start', '()'),
      r: { id: `r${i}`, type: 'CALLS', startNodeId: '0', endNodeId: String(i + 1), properties: {} },
      b: method(String(i + 1), 'B', `call${i}`, '()'),
    }));
    const fan = buildRelationGraph(rows);
    const laid = layoutRelationGraph(fan.nodes, fan.edges, 'LR');
    const bounds = relationGraphBounds(laid);
    // 不折行时 30 个节点叠成一列，高度约 30 × 98；折成 3 列后高度不到一半
    expect(bounds!.height).toBeLessThan(30 * 98 / 2);
    expect(bounds!.width).toBeGreaterThan(2 * RELATION_NODE_WIDTH);
  });

  it('多个互不相连的小片段各自布局，互不重叠且比挤成两列更紧凑', () => {
    const rows = Array.from({ length: 12 }, (_, i) => ({
      a: method(`${i}0`, 'A', 'a', '()'),
      r: { id: `e${i}`, type: 'CALLS', startNodeId: `${i}0`, endNodeId: `${i}1`, properties: {} },
      b: method(`${i}1`, 'B', 'b', '()'),
    }));
    const pairs = buildRelationGraph(rows);
    const laid = layoutRelationGraph(pairs.nodes, pairs.edges, 'LR');
    const bounds = relationGraphBounds(laid)!;
    laid.forEach((a, i) => laid.slice(i + 1).forEach((b) => {
      const overlapX = a.position.x < b.position.x + b.width! && b.position.x < a.position.x + a.width!;
      const overlapY = a.position.y < b.position.y + b.height! && b.position.y < a.position.y + a.height!;
      expect(overlapX && overlapY).toBe(false);
    }));
    // 12 对节点若全挤进两列高度约 12 × 98；打包后至少分成两排
    expect(bounds.width).toBeGreaterThan(2 * RELATION_NODE_WIDTH + 72);
    expect(bounds.height).toBeLessThan(12 * 98 - 98);
    // 调用方仍在被调用方左侧
    const pos = new Map(laid.map((n) => [n.id, n.position]));
    expect(pos.get('n-01')!.x).toBeLessThan(pos.get('n-11')!.x);
  });

  it('纯节点结果排成网格，不抛错', () => {
    const onlyNodes = buildRelationGraph([{ m: method('1', 'A', 'a', '()') }, { m: method('2', 'A', 'b', '()') }]);
    const laid = layoutRelationGraph(onlyNodes.nodes, onlyNodes.edges, 'LR');
    expect(laid[0].position).not.toEqual(laid[1].position);
  });
});

describe('neighborhoodOf', () => {
  it('返回相邻节点与关联边', () => {
    const { edges } = buildRelationGraph(javaRows);
    const nb = neighborhoodOf('n-11', edges);
    expect(nb.nodeIds).toEqual(new Set(['n-11', 'n-10', 'n-12']));
    expect(nb.edgeIds).toEqual(new Set(['e-500', 'e-501']));
    expect(neighborhoodOf('n-unknown', edges).nodeIds).toEqual(new Set(['n-unknown']));
  });
});
