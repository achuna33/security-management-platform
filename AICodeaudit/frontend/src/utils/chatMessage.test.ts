import { describe, expect, it } from 'vitest';
import {
  createIncrementalNoiseFilter,
  isModelFailureText,
  parseThinkFromContent,
  stripWorkflowNoise,
} from './chatMessage';

/**
 * 整改 ② 的算法核心测试：增量噪声过滤（createIncrementalNoiseFilter）在任意
 * chunk 切分下，finalize 结果必须与全量 stripWorkflowNoise(全文) 逐字节一致——
 * 特别是噪声词恰好跨 chunk / 跨 flush 边界的场景（安全边界回退算法的正确性）。
 */

describe('createIncrementalNoiseFilter', () => {
  it('逐段 push 后 finalize 与全量清洗一致（含跨 chunk 噪声词）', () => {
    const full =
      '前缀说明\n\nworkflow_started 模型开始分析\nnode_started 补码阶段 message_end 结论如下：\n没有完整词的下划线变量 keep_node_started_x 不应被跨界误删 workflow_fin' +
      'ished 收尾 node_finis' +
      'hed 结束';
    const expected = stripWorkflowNoise(full);
    // 切成 1~7 字符的碎 chunk，模拟最细粒度 SSE 分帧
    for (let size = 1; size <= 7; size += 1) {
      const filter = createIncrementalNoiseFilter();
      let last = '';
      for (let i = 0; i < full.length; i += size) {
        last = filter.push(full.slice(i, i + size));
      }
      expect(filter.finalize()).toBe(expected);
      expect(last).toBe(expected.slice(0, last.length)); // 中间态是最终文本的前缀（不回退、不重复）
    }
  });

  it('噪声词完整地跨 flush 边界时被删除（安全边界回退）', () => {
    const filter = createIncrementalNoiseFilter();
    filter.push('结论 message_');
    filter.push('end 尾部');
    expect(filter.finalize()).toBe('结论  尾部'.trim());
  });

  it('噪声词前缀结尾时暂不折叠，等后续 chunk 拼齐后一次删除', () => {
    const filter = createIncrementalNoiseFilter();
    const a = filter.push('x'.repeat(64) + 'node_star');
    // 'node_star' 是 node_started 的前缀，应滞留 pending，不进入已定稿文本
    expect(a.endsWith('node_star')).toBe(false);
    const b = filter.push('ted done');
    expect(filter.finalize()).toBe(`${'x'.repeat(64)} done`);
  });

  it('replace 整段替换（fullAnswer 语义）', () => {
    const filter = createIncrementalNoiseFilter();
    filter.push('旧内容 workflow_started 旧内容');
    expect(filter.replace('新内容 message_end 完成')).toBe(stripWorkflowNoise('新内容 message_end 完成'));
    expect(filter.finalize()).toBe('新内容  完成'.trim());
  });

  it('reset 清空折叠器', () => {
    const filter = createIncrementalNoiseFilter();
    filter.push('abc');
    filter.reset();
    expect(filter.finalize()).toBe('');
  });

  it('随机语料 + 随机分帧的一致性（含中文/换行/代码片段）', () => {
    const corpus = [
      '## 审计结论\n\n',
      '```java\nString q = "select * from t where id=" + id;\n```\n\n',
      'workflow_startednode_startedmessage_end',
      '表尾 node_finished workflow_finished',
      '无噪声正文 — 保留 <think> 标签外内容',
    ].join('');
    const expected = stripWorkflowNoise(corpus);
    for (let seed = 0; seed < 20; seed += 1) {
      // 简单确定性伪随机分帧
      let rnd = seed * 2654435761 % 4294967296;
      const nextLen = () => {
        rnd = (rnd * 1103515245 + 12345) % 2147483648;
        return 1 + (rnd % 13);
      };
      const filter = createIncrementalNoiseFilter();
      let i = 0;
      while (i < corpus.length) {
        const len = nextLen();
        filter.push(corpus.slice(i, i + len));
        i += len;
      }
      expect(filter.finalize()).toBe(expected);
    }
  });
});

describe('parseThinkFromContent', () => {
  it('闭合成对 <think> 拆入 thinking 并从正文移除', () => {
    const parsed = parseThinkFromContent('<think>推理A</think>正文内容', undefined);
    expect(parsed.thinking).toBe('推理A');
    expect(parsed.content).toBe('正文内容');
    expect(parsed.thinkClosed).toBe(true);
  });

  it('未闭合 <think> 视为进行中思考（流式）', () => {
    const parsed = parseThinkFromContent('正文<think>思考中', undefined);
    expect(parsed.thinking).toBe('思考中');
    expect(parsed.content).toBe('正文');
    expect(parsed.thinkClosed).toBe(false);
  });

  it('显式 thinking 与内嵌 think 段合并', () => {
    const parsed = parseThinkFromContent('<think>内嵌</think>正文', '显式');
    expect(parsed.thinking).toBe('显式\n内嵌');
  });
});

describe('isModelFailureText', () => {
  it('识别模型类错误文案', () => {
    expect(isModelFailureText('模型未返回有效内容')).toBe(true);
    expect(isModelFailureText('PluginInvokeError: boom')).toBe(true);
    expect(isModelFailureText('  ')).toBe(false);
    expect(isModelFailureText(null)).toBe(false);
    expect(isModelFailureText('正常审计结论')).toBe(false);
  });
});
