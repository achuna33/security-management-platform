import { describe, expect, it } from 'vitest';
import { SINGLE_NODE_TAG, TAINT_ROLE_META, taintNodeTag, toTaintChainModel } from './taintChain';

describe('污点链画布的角色文字（与审计页节点列表同一套叫法）', () => {
  it('多节点链：首节点「▲ 来源」、中间「→」、尾节点「● 污点源」', () => {
    const model = toTaintChainModel({ nodeKeys: ['com.x.A.a()V', 'com.x.B.b()V', 'com.x.C.c()V'], verdict: 'CONFIRMED' });
    const tags = model.nodes.map((node) => taintNodeTag(node, model.nodes.length === 1));
    expect(tags).toEqual(['▲ 来源', '→', '● 污点源']);
    expect(model.nodes.map((node) => node.role)).toEqual(['SOURCE', 'PROPAGATE', 'SINK']);
  });

  it('角色标签里不再出现英文 SOURCE / SINK / SANITIZER；图标保留', () => {
    expect(TAINT_ROLE_META).toMatchObject({
      SOURCE: { label: '来源', tag: '▲ 来源' },
      PROPAGATE: { label: '跟踪', tag: '→' },
      SANITIZER: { label: '净化点', tag: '⏹ 净化点' },
      SINK: { label: '污点源', tag: '● 污点源' },
    });
    Object.values(TAINT_ROLE_META).forEach((meta) => {
      expect(meta.label).not.toMatch(/[A-Z]{4,}/);
      expect(meta.tag).not.toMatch(/[A-Z]{4,}/);
    });
  });

  it('已否决且证据落在中间节点：该节点标「⏹ 净化点」', () => {
    // file#method 形态的节点键：证据文件与节点键的文件段一致即命中
    const model = toTaintChainModel({
      nodeKeys: ['com/x/A.java#a', 'com/x/San.java#s', 'com/x/C.java#c'],
      verdict: 'REFUTED',
      evidenceRefs: [{ file: 'com/x/San.java', lineStart: 12 }],
    });
    expect(model.nodes[1].role).toBe('SANITIZER');
    expect(taintNodeTag(model.nodes[1], false)).toBe('⏹ 净化点');
  });

  it('单节点链（深度 0 路径）：唯一的节点标「命中项」，不叫「污点源」', () => {
    // 16679 的形态：唯一的配置文件节点原先被标成「污点源」
    const model = toTaintChainModel({ nodeKeys: ['org.jeecg.modules.jmreport.b.a.a.<init>()V'], verdict: 'CONFIRMED' });
    expect(model.nodes).toHaveLength(1);
    expect(SINGLE_NODE_TAG).toBe('命中项');
    expect(taintNodeTag(model.nodes[0], true)).toBe('命中项');
    // 内部角色仍是 SINK：画布的红色枢纽样式不变，只是不再把它叫「污点源」
    expect(model.nodes[0].role).toBe('SINK');
    expect(taintNodeTag(model.nodes[0], false)).toBe('● 污点源');
  });
});
