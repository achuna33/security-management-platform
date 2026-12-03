import { describe, expect, it } from 'vitest';
import {
  describeCallSiteNotice,
  describeDefectLine,
  emptyLocateMeta,
  extractMethodBlock,
  findMethodDefinitionLine,
  findMethodOccurrenceLine,
  findTypeDeclarationLine,
  jvmParamTypesOf,
  parseLocateMeta,
  parseNodeKey,
  type SourceLocateMeta,
} from './methodLocation';

// 混淆类 l：同名重载 b() / b(String)，调用点嵌在别的调用里（测试中 6 个错行节点的形态）
const OVERLOAD_CLASS = [
  'package org.example;',
  'public class l {',
  '    public static boolean b() {',
  '        return true;',
  '    }',
  '    public static String b(String drive) {',
  '        String cmd = drive + " (";',
  '        try {',
  '            Process p = Runtime.getRuntime().exec(cmd);',
  '        } catch (Exception e) {',
  '        }',
  '        return null;',
  '    }',
  '    public void outer(String[] ccc) {',
  '        if (!ccc[1].equals(l.b())) {',
  '            return;',
  '        }',
  '    }',
  '}',
].join('\n');

const INTERFACE = [
  'package org.example;',
  'public interface IJmReportMapService {',
  '    JmReportMap queryMapByCode(String code, String org, String tenant, String mapType);',
  '}',
].join('\n');

describe('findMethodDefinitionLine：只认定义形态，调用点不算', () => {
  it('嵌在别的调用里的同名调用点不会被当成定义行（无参数类型时也不）', () => {
    expect(findMethodDefinitionLine(OVERLOAD_CLASS, { methodName: 'b' })).toBe(3);
    expect(findMethodDefinitionLine(OVERLOAD_CLASS, { methodName: 'b', paramTypes: [] })).toBe(3);
  });

  it('按参数类型落到对应的重载上', () => {
    expect(findMethodDefinitionLine(OVERLOAD_CLASS, { methodName: 'b', paramTypes: ['String'] })).toBe(6);
    // 类型名写法对不上但同参数个数的声明只有一个：可以认
    expect(findMethodDefinitionLine(OVERLOAD_CLASS, { methodName: 'b', paramTypes: ['String[]'] })).toBe(6);
  });

  it('同参数个数的重载有多个且类型都对不上：歧义，不取第一个', () => {
    const code = [
      'class G {',
      '    void a(JSONObject json) {',
      '    }',
      '    void a(SseEmitter emitter) {',
      '    }',
      '}',
    ].join('\n');
    expect(findMethodDefinitionLine(code, { methodName: 'a', paramTypes: ['SseEmitter'] })).toBe(4);
    expect(findMethodDefinitionLine(code, { methodName: 'a', paramTypes: ['Unknown'] })).toBe(0);
  });

  it('obj.m( / this.m( / return m( / new m( 都是调用点', () => {
    const code = [
      'class A {',
      '    void run() {',
      '        helper.exec("x");',
      '        this.exec("y");',
      '        return exec("z");',
      '        exec("w");',
      '        new exec("v");',
      '    }',
      '    static void exec(String cmd) {',
      '    }',
      '}',
    ].join('\n');
    expect(findMethodDefinitionLine(code, { methodName: 'exec' })).toBe(9);
    expect(findMethodDefinitionLine(code, { methodName: 'exec', paramTypes: ['String'] })).toBe(9);
  });

  it('接口声明（无方法体，可带 throws）按定义形态命中', () => {
    expect(
      findMethodDefinitionLine(INTERFACE, { methodName: 'queryMapByCode', paramTypes: ['String', 'String', 'String', 'String'] })
    ).toBe(3);
    expect(
      findMethodDefinitionLine(INTERFACE, { methodName: 'queryMapByCode', paramTypes: ['String', 'String'] })
    ).toBe(0);

    // 真实形态（16623 第 5 跳）：同参数个数的两个声明，按类型落到第二个
    const throwing = [
      'public interface a {',
      '    public void a(HttpServletResponse var1, String var2) throws IOException;',
      '',
      '    public void a(String var1, String var2) throws IOException;',
      '}',
    ].join('\n');
    expect(findMethodDefinitionLine(throwing, { methodName: 'a', paramTypes: ['String', 'String'] })).toBe(4);
    expect(findMethodDefinitionLine(throwing, { methodName: 'a', paramTypes: ['Response', 'String'] })).toBe(2);
  });

  it('参数列表跨行时按起始行返回，并按类型消歧', () => {
    const code = [
      'class Svc {',
      '    public Result handle(',
      '        String name,',
      '        Map<String, Object> params) {',
      '        return null;',
      '    }',
      '    public Result handle(int id) {',
      '        return null;',
      '    }',
      '}',
    ].join('\n');
    expect(findMethodDefinitionLine(code, { methodName: 'handle', paramTypes: ['String', 'Map'] })).toBe(2);
    expect(findMethodDefinitionLine(code, { methodName: 'handle', paramTypes: ['int'] })).toBe(7);
  });

  it('构造器、注解同行、泛型方法、C 风格数组、可变参数', () => {
    const code = [
      'class C {',
      '    public C(String name) {',
      '    }',
      '    @Override',
      '    @SuppressWarnings("unchecked")',
      '    public void plain() {',
      '    }',
      '    public static <T> T first(List<T> list, int... more) {',
      '        return null;',
      '    }',
      '    void arrays(int a[], final java.util.List<? extends Number>[] b) {',
      '    }',
      '}',
    ].join('\n');
    expect(findMethodDefinitionLine(code, { methodName: 'C', paramTypes: ['String'] })).toBe(2);
    expect(findMethodDefinitionLine(code, { methodName: 'plain', paramTypes: [] })).toBe(6);
    expect(findMethodDefinitionLine(code, { methodName: 'first', paramTypes: ['List', 'int[]'] })).toBe(8);
    expect(findMethodDefinitionLine(code, { methodName: 'arrays', paramTypes: ['int[]', 'List[]'] })).toBe(11);
  });

  it('左大括号另起一行（Allman 风格）也算定义', () => {
    const code = ['class D {', '    public void other(int a)', '    {', '        return;', '    }', '}'].join('\n');
    expect(findMethodDefinitionLine(code, { methodName: 'other', paramTypes: ['int'] })).toBe(2);
  });

  it('参数个数对不上时不猜到别的重载上', () => {
    expect(findMethodDefinitionLine(OVERLOAD_CLASS, { methodName: 'b', paramTypes: ['String', 'String'] })).toBe(0);
    expect(findMethodDefinitionLine(OVERLOAD_CLASS, { methodName: 'missing', paramTypes: [] })).toBe(0);
  });

  it('注释与字符串里的同名文本不参与', () => {
    const code = [
      'class E {',
      '    // void fake() {',
      '    /* void fake() { */',
      '    String doc = "void fake() {";',
      '    void fake() {',
      '    }',
      '}',
    ].join('\n');
    expect(findMethodDefinitionLine(code, { methodName: 'fake' })).toBe(5);
  });

  it('afterLine 之前的行不参与', () => {
    expect(findMethodDefinitionLine(OVERLOAD_CLASS, { methodName: 'b', paramTypes: [], afterLine: 4 })).toBe(0);
  });
});

describe('findMethodOccurrenceLine：纯文本锚定（含调用点）', () => {
  it('取第一处同名出现；afterLine 之后可落到调用点', () => {
    expect(findMethodOccurrenceLine(OVERLOAD_CLASS, 'b')).toBe(3);
    expect(findMethodOccurrenceLine(OVERLOAD_CLASS, 'b', 6)).toBe(15);
    expect(findMethodOccurrenceLine(OVERLOAD_CLASS, 'exec')).toBe(9);
  });
});

describe('jvmParamTypesOf', () => {
  it('描述符 → 简单类型名；非 JVM 形态返回 null', () => {
    expect(jvmParamTypesOf('org.a.B.m(Ljava/lang/String;ILjava/util/List;[Ljava/lang/Object;)V')).toEqual([
      'String',
      'int',
      'List',
      'Object[]',
    ]);
    expect(jvmParamTypesOf('org.a.B.m()V')).toEqual([]);
    expect(jvmParamTypesOf('app/controllers/Home.php#index')).toBeNull();
  });
});

describe('extractMethodBlock', () => {
  it('从声明行到方法体闭合行；抽象方法到分号行', () => {
    const block = extractMethodBlock(OVERLOAD_CLASS, 6);
    expect(block?.startLine).toBe(6);
    expect(block?.endLine).toBe(13);
    expect(block?.text.startsWith('    public static String b(String drive) {')).toBe(true);

    const iface = extractMethodBlock(INTERFACE, 3);
    expect(iface).toEqual({ startLine: 3, endLine: 3, text: INTERFACE.split('\n')[2] });
  });

  it('方法体内的字符串/注释里的花括号不影响配对', () => {
    const code = [
      'class F {',
      '    void m() {',
      '        String s = "}{";',
      '        // }',
      '        /* { } */',
      '        if (s != null) {',
      '        }',
      '    }',
      '}',
    ].join('\n');
    expect(extractMethodBlock(code, 2)?.endLine).toBe(8);
  });

  it('起始行不是声明（方法体内部、块边界）或越界时返回 null', () => {
    expect(extractMethodBlock(OVERLOAD_CLASS, 4)).toBeNull();
    expect(extractMethodBlock(OVERLOAD_CLASS, 5)).toBeNull();
    expect(extractMethodBlock(OVERLOAD_CLASS, 999)).toBeNull();
    expect(extractMethodBlock('', 1)).toBeNull();
  });
});

describe('parseNodeKey：链节点键 → 类与方法', () => {
  it('JVM 逻辑签名', () => {
    expect(parseNodeKey('org.a.b.C.queryMapByCode(Ljava/lang/String;I)V')).toEqual({
      className: 'org.a.b.C',
      methodName: 'queryMapByCode',
    });
    expect(parseNodeKey('java.io.FileOutputStream.<init>(Ljava/lang/String;)V')).toEqual({
      className: 'java.io.FileOutputStream',
      methodName: undefined,
    });
  });

  it('file#method 形态与无法解析的键', () => {
    expect(parseNodeKey('app/controllers/Home.php#index')).toEqual({
      className: 'app/controllers/Home.php',
      methodName: 'index',
    });
    expect(parseNodeKey('Home.php#')).toEqual({ className: 'Home.php', methodName: undefined });
    expect(parseNodeKey('Unknown.file-scope')).toBeNull();
    expect(parseNodeKey('')).toBeNull();
  });
});

describe('parseLocateMeta：接口返回的调用点定位元数据（宽松解析）', () => {
  it('新后端返回匹配级别与未定位原因；旧后端不返回时为空', () => {
    expect(
      parseLocateMeta({
        callSiteMatch: 'NAME_ONLY',
        callSiteNearMisses: [{ line: 89, argCount: 3 }, { line: 'x' }, null],
        callSiteCandidates: [409, 414, 'bad', 0],
        callSiteParseFailed: true,
      })
    ).toEqual({
      callSiteMatch: 'NAME_ONLY',
      callSiteCandidates: [409, 414],
      callSiteParseFailed: true,
      callSiteNearMisses: [{ line: 89, argCount: 3 }],
    });
    expect(parseLocateMeta({ callSiteLine: 46 })).toEqual({
      callSiteMatch: null,
      callSiteCandidates: [],
      callSiteParseFailed: false,
      callSiteNearMisses: [],
    });
    expect(parseLocateMeta(undefined)).toEqual({
      callSiteMatch: null,
      callSiteCandidates: [],
      callSiteParseFailed: false,
      callSiteNearMisses: [],
    });
  });
});

describe('describeCallSiteNotice：调用点未定位时如实说明原因', () => {
  const meta = (patch: Partial<SourceLocateMeta>): SourceLocateMeta => ({ ...emptyLocateMeta(true), ...patch });

  it('定位到且类型匹配：不提示；NAME_ONLY：提示接收者类型未证实', () => {
    expect(describeCallSiteNotice(149, meta({ callSiteMatch: 'EXACT' }), 1)).toBeNull();
    expect(describeCallSiteNotice(149, null, 1)).toBeNull();
    expect(describeCallSiteNotice(152, meta({ callSiteMatch: 'NAME_ONLY' }), 1)).toMatchObject({
      kind: 'call-site',
      tone: 'info',
    });
  });

  it('解析失败 / 多处并列 / 实参个数不一致 / 什么都没有：各给对应文案', () => {
    expect(describeCallSiteNotice(0, meta({ callSiteParseFailed: true }), 1)).toMatchObject({
      tone: 'warning',
      text: expect.stringContaining('不是合法 Java'),
    });
    expect(describeCallSiteNotice(0, meta({ callSiteCandidates: [409, 414] }), 1)).toEqual({
      kind: 'call-site',
      tone: 'warning',
      text: '未定位到调用点：本方法内有 2 处同名调用（第 409、414 行），无法确定是哪一处',
    });
    expect(describeCallSiteNotice(0, meta({ callSiteNearMisses: [{ line: 871, argCount: 5 }] }), 4)).toEqual({
      kind: 'call-site',
      tone: 'warning',
      text: '未定位到调用点：本方法内有同名调用 1 处（5 个实参），与调用图记录的 4 个形参不一致',
    });
    expect(describeCallSiteNotice(0, null, 2)).toMatchObject({ tone: 'info', kind: 'call-site' });
  });
});

describe('describeDefectLine：漏洞行号口径（反编译文本行 / 扫描记录行号）', () => {
  it('有反编译文本锚定行：展示锚定行并写明两个行号的含义', () => {
    expect(describeDefectLine(935, 766, true)).toEqual({
      displayLine: 766,
      source: 'decompiled',
      label: '反编译文本行',
      note: '反编译文本行 L766（已与代码面板的高亮对齐）；扫描记录行号 L935 是原始源码行，两者不逐行对应',
    });
    // 锚定行与记录行号相同（或记录没有行号）时不重复说明
    expect(describeDefectLine(766, 766, true)?.note).toBe('反编译文本行 L766（已与代码面板的高亮对齐）');
    expect(describeDefectLine(0, 766, true)?.displayLine).toBe(766);
  });

  it('反编译但尚未定位到文本行：行号照旧，标明不逐行对应', () => {
    expect(describeDefectLine(1942, null, true)).toEqual({
      displayLine: 1942,
      source: 'scan',
      label: '扫描行号',
      note: '扫描记录行号 L1942 是原始源码行；代码面板展示的是反编译文本，两者不逐行对应（尚未定位到对应的文本行）',
    });
    expect(describeDefectLine(1942, 0, true)?.source).toBe('scan');
  });

  it('非反编译源码或没有行号：不加说明', () => {
    expect(describeDefectLine(1942, null, false)).toBeNull();
    expect(describeDefectLine(0, null, true)).toBeNull();
    expect(describeDefectLine(0, null, false)).toBeNull();
  });
});

describe('findTypeDeclarationLine', () => {
  const code = [
    'package org.example;',
    'public final class Foo<T> extends Bar {',
    '    static class Inner {',
    '    }',
    '}',
    'interface Marker {',
    '}',
    'record Point(int x, int y) {',
    '}',
  ].join('\n');

  it('按类全名 / 简单名 / 内部类名找到类型声明行', () => {
    expect(findTypeDeclarationLine(code, 'org.example.Foo')).toBe(2);
    expect(findTypeDeclarationLine(code, 'Foo')).toBe(2);
    expect(findTypeDeclarationLine(code, 'org.example.Foo$Inner')).toBe(3);
    expect(findTypeDeclarationLine(code, 'org.example.Marker')).toBe(6);
    expect(findTypeDeclarationLine(code, 'org.example.Point')).toBe(8);
    expect(findTypeDeclarationLine(code, 'org.example.Missing')).toBe(0);
    expect(findTypeDeclarationLine('', 'Foo')).toBe(0);
  });
});
