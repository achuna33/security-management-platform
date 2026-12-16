import { describe, expect, it } from 'vitest';
import {
  detectLanguageFromEntryNames,
  detectLanguageFromFile,
  listZipEntryNames,
} from './archiveLanguageDetect';

/**
 * 测试用 zip 构造器：只写目录结构（本地头 + 中央目录 + EOCD），条目内容为空。
 * 语言识别只读中央目录的文件名，不读内容，所以这样构造就够了。
 */
interface ZipEntry {
  name: string;
  /** false = 不带 UTF-8 标志（模拟旧工具打出的本地编码文件名） */
  utf8?: boolean;
}

const encoder = new TextEncoder();

const pushU16 = (bytes: number[], value: number): void => {
  bytes.push(value & 0xff, (value >>> 8) & 0xff);
};
const pushU32 = (bytes: number[], value: number): void => {
  bytes.push(value & 0xff, (value >>> 8) & 0xff, (value >>> 16) & 0xff, (value >>> 24) & 0xff);
};
const pushU64 = (bytes: number[], value: number): void => {
  pushU32(bytes, value % 0x100000000);
  pushU32(bytes, Math.floor(value / 0x100000000));
};

const encodeName = (entry: ZipEntry): number[] => (entry.utf8 === false
  ? Array.from(entry.name, (char) => char.charCodeAt(0) & 0xff)
  : Array.from(encoder.encode(entry.name)));

const buildZip = (
  entries: ZipEntry[],
  options: { zip64?: boolean; comment?: string } = {},
): Uint8Array<ArrayBuffer> => {
  const local: number[] = [];
  const central: number[] = [];
  const offsets: number[] = [];
  for (const entry of entries) {
    const name = encodeName(entry);
    offsets.push(local.length);
    pushU32(local, 0x04034b50);
    pushU16(local, 20);
    pushU16(local, entry.utf8 === false ? 0 : 0x0800);
    pushU16(local, 0);
    pushU16(local, 0);
    pushU16(local, 0);
    pushU32(local, 0);
    pushU32(local, 0);
    pushU32(local, 0);
    pushU16(local, name.length);
    pushU16(local, 0);
    local.push(...name);
  }
  const centralOffset = local.length;
  entries.forEach((entry, index) => {
    const name = encodeName(entry);
    pushU32(central, 0x02014b50);
    pushU16(central, 20);
    pushU16(central, 20);
    pushU16(central, entry.utf8 === false ? 0 : 0x0800);
    pushU16(central, 0);
    pushU16(central, 0);
    pushU16(central, 0);
    pushU32(central, 0);
    pushU32(central, 0);
    pushU32(central, 0);
    pushU16(central, name.length);
    pushU16(central, 0);
    pushU16(central, 0);
    pushU16(central, 0);
    pushU16(central, 0);
    pushU32(central, 0);
    pushU32(central, offsets[index]);
    central.push(...name);
  });
  const centralSize = central.length;

  const tail: number[] = [];
  if (options.zip64) {
    const zip64Offset = centralOffset + centralSize;
    pushU32(tail, 0x06064b50);
    pushU64(tail, 44);
    pushU16(tail, 45);
    pushU16(tail, 45);
    pushU32(tail, 0);
    pushU32(tail, 0);
    pushU64(tail, entries.length);
    pushU64(tail, entries.length);
    pushU64(tail, centralSize);
    pushU64(tail, centralOffset);
    pushU32(tail, 0x07064b50);
    pushU32(tail, 0);
    pushU64(tail, zip64Offset);
    pushU32(tail, 1);
  }
  const comment = options.comment ? Array.from(encoder.encode(options.comment)) : [];
  pushU32(tail, 0x06054b50);
  pushU16(tail, 0);
  pushU16(tail, 0);
  pushU16(tail, options.zip64 ? 0xffff : entries.length);
  pushU16(tail, options.zip64 ? 0xffff : entries.length);
  pushU32(tail, options.zip64 ? 0xffffffff : centralSize);
  pushU32(tail, options.zip64 ? 0xffffffff : centralOffset);
  pushU16(tail, comment.length);
  tail.push(...comment);

  const out = new Uint8Array(local.length + central.length + tail.length);
  out.set(local, 0);
  out.set(central, local.length);
  out.set(tail, local.length + central.length);
  return out;
};

const many = (pattern: (index: number) => string, count: number): ZipEntry[] =>
  Array.from({ length: count }, (_, index) => ({ name: pattern(index) }));

describe('压缩包目录读取', () => {
  it('读出 zip 的文件名清单，目录项不算文件', async () => {
    const zip = buildZip([
      { name: 'app/' },
      { name: 'app/go.mod' },
      { name: 'app/cmd/main.go' },
      { name: 'app/内部/服务.go' },
    ]);
    const names = await listZipEntryNames(new Blob([zip]));
    expect([...names].sort()).toEqual(['app/cmd/main.go', 'app/go.mod', 'app/内部/服务.go']);
  });

  it('带注释的 zip 仍能定位目录', async () => {
    const zip = buildZip([{ name: 'a.go' }], { comment: 'made by some tool, with a long comment '.repeat(50) });
    await expect(listZipEntryNames(new Blob([zip]))).resolves.toEqual(['a.go']);
  });

  it('zip64（条目数超出 16 位）的包同样可读', async () => {
    const zip = buildZip(many((index) => `src/file-${index}.go`, 3), { zip64: true });
    await expect(listZipEntryNames(new Blob([zip]))).resolves.toHaveLength(3);
  });

  it('不是 zip 的内容如实报错，不猜', async () => {
    await expect(listZipEntryNames(new Blob([encoder.encode('this is not a zip file at all')])))
      .rejects.toThrow();
  });
});

describe('依据文件清单识别语言', () => {
  it('Go 项目：go.mod + 源文件', () => {
    const result = detectLanguageFromEntryNames(
      ['sub2api-main/go.mod', 'sub2api-main/cmd/server/main.go', 'sub2api-main/internal/a.go'],
      'zip',
    );
    expect(result.language).toBe('go');
    expect(result.inspectable).toBe(true);
    expect(result.artifactPackage).toBe(false);
    expect(result.ambiguous).toBe(false);
    expect(result.reason).toContain('go.mod');
    expect(result.reason).toContain('2 个源文件');
  });

  it('Java 源码项目：pom.xml + .java', () => {
    const result = detectLanguageFromEntryNames(
      ['app/pom.xml', 'app/src/main/java/com/a/A.java', 'app/src/main/java/com/a/B.java'],
      'zip',
    );
    expect(result.language).toBe('java源码');
    expect(result.artifactPackage).toBe(false);
  });

  it('编译后的 war：按 Java 字节码处理', () => {
    const result = detectLanguageFromEntryNames(
      ['META-INF/MANIFEST.MF', 'WEB-INF/web.xml', 'WEB-INF/classes/com/a/A.class', 'WEB-INF/lib/spring-core-6.1.jar'],
      'war',
    );
    expect(result.language).toBe('java字节码');
    expect(result.artifactPackage).toBe(true);
    expect(result.reason).toContain('编译后的 Java 包');
  });

  it('只含 .java 的 sources jar：按 Java 源码处理', () => {
    const result = detectLanguageFromEntryNames(
      ['com/a/A.java', 'com/a/B.java', 'META-INF/MANIFEST.MF'],
      'jar',
    );
    expect(result.language).toBe('java源码');
    expect(result.artifactPackage).toBe(false);
  });

  it('源码项目里夹带了构建输出，不会被误判成字节码', () => {
    const result = detectLanguageFromEntryNames(
      [
        'app/pom.xml',
        ...many((index) => `app/src/main/java/com/a/C${index}.java`, 12).map((entry) => entry.name),
        ...many((index) => `app/target/classes/com/a/C${index}.class`, 12).map((entry) => entry.name),
        'app/target/app/WEB-INF/classes/com/a/A.class',
      ],
      'zip',
    );
    expect(result.language).toBe('java源码');
    expect(result.artifactPackage).toBe(false);
  });

  it('老式 web 工程（WEB-INF/classes 与 src 并存）：源文件够多按源码', () => {
    const result = detectLanguageFromEntryNames(
      [
        'WebContent/WEB-INF/web.xml',
        ...many((index) => `WebContent/WEB-INF/classes/com/a/C${index}.class`, 40).map((entry) => entry.name),
        ...many((index) => `src/com/a/C${index}.java`, 30).map((entry) => entry.name),
      ],
      'zip',
    );
    expect(result.language).toBe('java源码');
  });

  it('apk 按字节码处理', () => {
    const result = detectLanguageFromEntryNames(
      ['AndroidManifest.xml', 'classes.dex', 'resources.arsc'],
      'apk',
    );
    expect(result.language).toBe('java字节码');
    expect(result.artifactPackage).toBe(true);
  });

  it('前后端都在的包：取代码量最大的一种，并标明不止一种语言', () => {
    const result = detectLanguageFromEntryNames(
      [
        'app/go.mod',
        ...many((index) => `app/internal/handler/h${index}.go`, 200).map((entry) => entry.name),
        'app/web/package.json',
        ...many((index) => `app/web/src/views/V${index}.vue`, 40).map((entry) => entry.name),
      ],
      'zip',
    );
    expect(result.language).toBe('go');
    expect(result.ambiguous).toBe(true);
    expect(result.reason).toContain('不止一种语言');
    expect(result.candidates.map((candidate) => candidate.language)).toEqual(['go', 'javascript']);
  });

  it('第三方自带目录（node_modules / vendor）不算项目自己的语言', () => {
    const result = detectLanguageFromEntryNames(
      [
        'app/pom.xml',
        ...many((index) => `app/src/main/java/com/a/C${index}.java`, 60).map((entry) => entry.name),
        'app/ui/package.json',
        ...many((index) => `app/ui/node_modules/lib-${index}/index.js`, 900).map((entry) => entry.name),
      ],
      'zip',
    );
    expect(result.language).toBe('java源码');
    expect(result.ambiguous).toBe(false);
  });

  it('前端项目：package.json + ts/vue', () => {
    const result = detectLanguageFromEntryNames(
      ['web/package.json', 'web/src/main.ts', 'web/src/App.vue'],
      'zip',
    );
    expect(result.language).toBe('javascript');
  });

  it('Python / PHP / C# / C++ 各自按源文件与工程文件识别', () => {
    expect(detectLanguageFromEntryNames(['svc/requirements.txt', 'svc/app/main.py'], 'zip').language).toBe('python');
    expect(detectLanguageFromEntryNames(['site/composer.json', 'site/index.php'], 'zip').language).toBe('php');
    expect(detectLanguageFromEntryNames(['src/App.sln', 'src/App/App.csproj', 'src/App/Program.cs'], 'zip').language).toBe('csharp');
    expect(detectLanguageFromEntryNames(['firmware/CMakeLists.txt', 'firmware/src/main.c', 'firmware/include/a.h'], 'zip').language).toBe('cpp');
  });

  it('只有清单、没有一行对应源文件，且还有别的语言在场：不下结论', () => {
    const result = detectLanguageFromEntryNames(
      ['repo/package.json', 'repo/go.mod', 'repo/README.md'],
      'zip',
    );
    expect(result.language).toBeNull();
    expect(result.reason).toContain('请手动选择语言');
  });

  it('什么依据都没有：不下结论并提示手选', () => {
    const result = detectLanguageFromEntryNames(['README.md', 'docs/design.pdf'], 'zip');
    expect(result.language).toBeNull();
    expect(result.inspectable).toBe(true);
  });
});

describe('对文件做识别', () => {
  it('zip 文件走目录识别', async () => {
    const zip = buildZip([{ name: 'go.mod' }, { name: 'main.go' }]);
    const result = await detectLanguageFromFile(new Blob([zip]), 'sub2api.zip');
    expect(result.language).toBe('go');
  });

  it('读不了目录的格式（rar/7z/tar）如实说明，不猜', async () => {
    for (const name of ['sub2api.7z', 'sub2api.rar', 'sub2api.tar.gz']) {
      const result = await detectLanguageFromFile(new Blob([new Uint8Array([1, 2, 3])]), name);
      expect(result.language).toBeNull();
      expect(result.inspectable).toBe(false);
    }
  });

  it('后缀是 zip 但内容不是 zip：如实说明', async () => {
    const result = await detectLanguageFromFile(
      new Blob([encoder.encode('plain text pretending to be a zip')]),
      'fake.zip',
    );
    expect(result.language).toBeNull();
    expect(result.inspectable).toBe(false);
    expect(result.reason).toContain('请手动选择语言');
  });
});
