import { describe, expect, it } from 'vitest';
import {
  callGraphPathKey,
  extractCallGraphPaths,
  normalizeChainNodeIdentity,
  type CallGraphRecord,
} from './callGraphPaths';

/**
 * 双登记形态回归（finding 22816 实测）：存量图对同一方法存在两套节点身份——
 * 字节码 invoke 描述符形态（含返回类型、含变长参数）与源码调用点形态（都缺），
 * 语义上是同一条调用链，展示侧路径键必须归一为同一身份。
 */
const FULL_FORM_NODES = {
  a: {
    name: 'uploadFileWithFileOutputStream',
    properties: {
      logicalId:
        'com.example.vuln.controller.FileUploadController.uploadFileWithFileOutputStream(Lorg/springframework/web/multipart/MultipartFile;)Ljava/lang/String;',
      className: 'com.example.vuln.controller.FileUploadController',
      name: 'uploadFileWithFileOutputStream',
    },
  },
  b: {
    name: 'uploadFileWithFileOutputStream',
    properties: {
      logicalId:
        'com.example.vuln.service.FileUploadService.uploadFileWithFileOutputStream(Lorg/springframework/web/multipart/MultipartFile;)Ljava/lang/String;',
      className: 'com.example.vuln.service.FileUploadService',
      name: 'uploadFileWithFileOutputStream',
    },
  },
  c: {
    name: 'copy',
    properties: {
      logicalId:
        'java.nio.file.Files.copy(Ljava/io/InputStream;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)J',
      className: 'java.nio.file.Files',
      name: 'copy',
    },
  },
};

const TRUNCATED_FORM_NODES = {
  a: {
    name: 'uploadFileWithFileOutputStream',
    properties: {
      logicalId:
        'com.example.vuln.controller.FileUploadController.uploadFileWithFileOutputStream(Lorg/springframework/web/multipart/MultipartFile;)',
      className: 'com.example.vuln.controller.FileUploadController',
      name: 'uploadFileWithFileOutputStream',
    },
  },
  b: {
    name: 'uploadFileWithFileOutputStream',
    properties: {
      logicalId:
        'com.example.vuln.service.FileUploadService.uploadFileWithFileOutputStream(Lorg/springframework/web/multipart/MultipartFile;)',
      className: 'com.example.vuln.service.FileUploadService',
      name: 'uploadFileWithFileOutputStream',
    },
  },
  c: {
    name: 'copy',
    properties: {
      logicalId: 'java.nio.file.Files.copy(Ljava/io/InputStream;Ljava/nio/file/Path;)',
      className: 'java.nio.file.Files',
      name: 'copy',
    },
  },
};

const chainOf = (nodes: Record<string, unknown>): CallGraphRecord => ({
  relationship: 'a->b->c',
  ...nodes,
}) as CallGraphRecord;

describe('normalizeChainNodeIdentity', () => {
  it('去返回类型尾巴：`m(La;)V` ≡ `m(La;)`', () => {
    expect(normalizeChainNodeIdentity('com.foo.Bar.baz(Ljava/lang/String;)V'))
      .toBe('com.foo.Bar.baz(Ljava/lang/String;)');
    expect(normalizeChainNodeIdentity('com.foo.Bar.baz(Ljava/lang/String;)'))
      .toBe('com.foo.Bar.baz(Ljava/lang/String;)');
  });

  it('折叠末位变长参数：`copy(In;Path;[Opt;)` ≡ `copy(In;Path;)`', () => {
    expect(normalizeChainNodeIdentity('java.nio.file.Files.copy(Ljava/io/InputStream;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)J'))
      .toBe('java.nio.file.Files.copy(Ljava/io/InputStream;Ljava/nio/file/Path;)');
    expect(normalizeChainNodeIdentity('java.nio.file.Files.copy(Ljava/io/InputStream;Ljava/nio/file/Path;)'))
      .toBe('java.nio.file.Files.copy(Ljava/io/InputStream;Ljava/nio/file/Path;)');
  });

  it('中间数组参数不折叠；末位数组参数（含多维）一律折叠', () => {
    expect(normalizeChainNodeIdentity('com.foo.Bar.b([Ljava/lang/String;I)V'))
      .toBe('com.foo.Bar.b([Ljava/lang/String;I)');
    // 取舍：末位数组无法区分「空实参变长参数的调用点形态」与「真实数组重载」，
    // 展示侧按变长参数折叠（详见 normalizeChainNodeIdentity 注释）
    expect(normalizeChainNodeIdentity('com.foo.Bar.b([[B)'))
      .toBe('com.foo.Bar.b()');
  });

  it('去 projectId 存储前缀（`62\\u001f…`）', () => {
    expect(normalizeChainNodeIdentity(`62\u001fcom.foo.Bar.b()`)).toBe('com.foo.Bar.b()');
  });

  it('非 JVM 形态原样返回：file#method、PHP/Go 键、缺参描述符', () => {
    expect(normalizeChainNodeIdentity('src/main/java/app/Foo.java#bar')).toBe('src/main/java/app/Foo.java#bar');
    expect(normalizeChainNodeIdentity('app/User.php#sendMessage')).toBe('app/User.php#sendMessage');
    expect(normalizeChainNodeIdentity('com.foo.Bar#baz')).toBe('com.foo.Bar#baz');
    expect(normalizeChainNodeIdentity('')).toBe('');
  });

  it('参数段不是合法 JVM 描述符时原样返回（不猜）', () => {
    expect(normalizeChainNodeIdentity('com.foo.Bar.m(weird)')).toBe('com.foo.Bar.m(weird)');
    expect(normalizeChainNodeIdentity('com.foo.Bar.m(Lunterminated')).toBe('com.foo.Bar.m(Lunterminated');
  });
});

describe('callGraphPathKey 双登记形态归一', () => {
  it('字节码完整形态与源码截断形态得到同一路径键', () => {
    expect(callGraphPathKey(chainOf(FULL_FORM_NODES)))
      .toBe(callGraphPathKey(chainOf(TRUNCATED_FORM_NODES)));
  });

  it('不同参数个数/类型仍是不同路径（不误合并）', () => {
    const overload = chainOf({
      ...FULL_FORM_NODES,
      c: {
        name: 'copy',
        properties: {
          logicalId: 'java.nio.file.Files.copy(Ljava/nio/file/Path;Ljava/io/OutputStream;)J',
          className: 'java.nio.file.Files',
          name: 'copy',
        },
      },
    });
    expect(callGraphPathKey(overload)).not.toBe(callGraphPathKey(chainOf(FULL_FORM_NODES)));
  });
});

describe('extractCallGraphPaths 双形态链去重', () => {
  it('root + 两形态兄弟链只列一条路径（22816 实测结构）', () => {
    const raw = {
      relationship: 'a->b->c',
      ...FULL_FORM_NODES,
      mapperCallerGraph: {
        chains: [
          chainOf(TRUNCATED_FORM_NODES),
          chainOf(FULL_FORM_NODES),
        ],
      },
    };
    const paths = extractCallGraphPaths(JSON.stringify(raw));
    expect(paths).toHaveLength(1);
    expect(paths[0].nodeCount).toBe(3);
  });

  it('真不同链（不同 sink）保留两条', () => {
    const raw = {
      relationship: 'a->b->c',
      ...FULL_FORM_NODES,
      mapperCallerGraph: {
        chains: [
          {
            relationship: 'a->b->c',
            ...FULL_FORM_NODES,
            c: {
              name: 'transferTo',
              properties: {
                logicalId: 'org.springframework.web.multipart.MultipartFile.transferTo(Ljava/io/File;)V',
                className: 'org.springframework.web.multipart.MultipartFile',
                name: 'transferTo',
              },
            },
          },
        ],
      },
    };
    const paths = extractCallGraphPaths(JSON.stringify(raw));
    expect(paths).toHaveLength(2);
  });
});
