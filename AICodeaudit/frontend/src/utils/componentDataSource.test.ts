import { describe, expect, it } from 'vitest';
import {
  COMPONENT_DATA_SOURCE_LABEL,
  COMPONENT_RESOLUTION_SOURCE_LABEL,
  componentDataSourceLabel,
  componentResolutionSourceLabel,
} from './componentDataSource';

/** 组件漏洞来源词表：内部枚举不再当正文给用户看 */
describe('componentDataSourceLabel', () => {
  it('翻译全部已知取值（与后端 ComponentPersistenceService / ComponentRiskServiceImpl 对齐）', () => {
    expect(componentDataSourceLabel('local')).toEqual({ text: '本地漏洞库' });
    expect(componentDataSourceLabel('online')).toEqual({ text: '在线 OSV' });
    expect(componentDataSourceLabel('hybrid')).toEqual({ text: '本地未命中 + 在线 OSV' });
    expect(Object.keys(COMPONENT_DATA_SOURCE_LABEL)).toHaveLength(3);
  });

  it('大小写与首尾空白不敏感', () => {
    expect(componentDataSourceLabel('LOCAL')).toEqual({ text: '本地漏洞库' });
    expect(componentDataSourceLabel(' Online ')).toEqual({ text: '在线 OSV' });
  });

  it('空值显示 —', () => {
    expect(componentDataSourceLabel(undefined)).toEqual({ text: '—' });
    expect(componentDataSourceLabel(null)).toEqual({ text: '—' });
    expect(componentDataSourceLabel('')).toEqual({ text: '—' });
    expect(componentDataSourceLabel('   ')).toEqual({ text: '—' });
  });

  it('未知非空值：正文固定「其他来源」，原文只进悬浮提示', () => {
    expect(componentDataSourceLabel('osv-cache')).toEqual({ text: '其他来源', tooltip: 'osv-cache' });
  });
});

/** 组件清单「来源」词表：版本怎么定下来的，内部取值不当正文 */
describe('componentResolutionSourceLabel', () => {
  it('翻译全部已知取值（与后端各依赖解析器对齐）', () => {
    expect(componentResolutionSourceLabel('manifest')).toEqual({ text: '清单声明' });
    expect(componentResolutionSourceLabel('lock')).toEqual({ text: '锁文件' });
    expect(componentResolutionSourceLabel('node-worker-lockfile')).toEqual({ text: '锁文件' });
    expect(componentResolutionSourceLabel('installed')).toEqual({ text: '已安装' });
    expect(componentResolutionSourceLabel('runtime-lib')).toEqual({ text: '运行时依赖' });
    expect(componentResolutionSourceLabel('sbom')).toEqual({ text: 'SBOM' });
    expect(componentResolutionSourceLabel('bom')).toEqual({ text: 'BOM 补全' });
    expect(componentResolutionSourceLabel('chat-hook')).toEqual({ text: '对话导入' });
    // 任何已知取值都不把原文当正文
    for (const key of Object.keys(COMPONENT_RESOLUTION_SOURCE_LABEL)) {
      expect(componentResolutionSourceLabel(key).text).not.toBe(key);
    }
  });

  it('大小写不敏感；空值显示 —；未知值正文「其他来源」、原文进悬浮提示', () => {
    expect(componentResolutionSourceLabel('Manifest')).toEqual({ text: '清单声明' });
    expect(componentResolutionSourceLabel(undefined)).toEqual({ text: '—' });
    expect(componentResolutionSourceLabel('')).toEqual({ text: '—' });
    expect(componentResolutionSourceLabel('vendor-api')).toEqual({ text: '其他来源', tooltip: 'vendor-api' });
  });
});
