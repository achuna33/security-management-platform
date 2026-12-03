import { describe, expect, it } from 'vitest';
import { describeReviewReason, splitReasonSegments } from './reviewReasonDisplay';

const plain = (display: NonNullable<ReturnType<typeof describeReviewReason>>): string =>
  display.segments.map((segment) => segment.text).join('');

describe('复核原因的用户可读展示', () => {
  it('空原因不渲染归因块', () => {
    expect(describeReviewReason(null)).toBeNull();
    expect(describeReviewReason('   ')).toBeNull();
  });

  it('已映射的主码 + 后缀：正文只有中文，前面带分桶标签，原始码不进正文', () => {
    const display = describeReviewReason('MODEL_UNCERTAIN_NOT_TERMINAL;SUPPLEMENT_EXHAUSTED');
    expect(display?.bucketLabel).toBe('送码缺口');
    expect(plain(display!)).toBe('模型未给出终局结论｜已服务端补码并复审仍无法判定');
    expect(display?.segments.every((segment) => !segment.isCode)).toBe(true);
    expect(display?.rawCode).toBe('MODEL_UNCERTAIN_NOT_TERMINAL;SUPPLEMENT_EXHAUSTED');
  });

  it('译文里自带的括注（PoC）不会被当成内部码剥掉', () => {
    const display = describeReviewReason('POC_MISSING');
    expect(plain(display!)).toBe('确认漏洞缺少可复现利用步骤（PoC），已降级复核');
    expect(display?.bucketLabel).toBe('证据缺失');
  });

  it('基础设施故障形态（带错误码方括号）：方括号里的码同样只留在原始码里', () => {
    const display = describeReviewReason('PATH_AUDIT_FAILED[STREAM_ERROR]');
    expect(plain(display!)).toBe('路径审计失败（基础设施故障，重审可解）');
    expect(display?.bucketLabel).toBe('审计失败');
  });

  it('码表没覆盖的新原因码：不丢弃，标记为内部码供渲染方降为次要颜色', () => {
    const display = describeReviewReason('SOME_NEW_REASON_CODE');
    expect(plain(display!)).toBe('SOME_NEW_REASON_CODE');
    expect(display?.segments).toEqual([{ text: 'SOME_NEW_REASON_CODE', isCode: true }]);
  });

  it('已映射主码 + 未映射后缀：主码译成中文，未映射后缀标记为内部码', () => {
    const display = describeReviewReason('MODEL_UNCERTAIN;SOME_NEW_SUFFIX');
    expect(plain(display!)).toBe('模型未决｜SOME_NEW_SUFFIX');
    expect(display?.segments.map((segment) => segment.isCode)).toEqual([false, true]);
  });

  it('原因本身是自由文本：不会显示成「原文（原文）」', () => {
    const display = describeReviewReason('模型超时');
    expect(plain(display!)).toBe('模型超时');
    expect(display?.segments.every((segment) => !segment.isCode)).toBe(true);
  });
});

describe('splitReasonSegments', () => {
  it('没有内部码时返回单段', () => {
    expect(splitReasonSegments('证据不完整')).toEqual([{ text: '证据不完整', isCode: false }]);
  });

  it('按大写标识符切片，带方括号参数的码保持完整', () => {
    expect(splitReasonSegments('补充 SUPPLEMENT_UNRESOLVED[validateFile] 后')).toEqual([
      { text: '补充 ', isCode: false },
      { text: 'SUPPLEMENT_UNRESOLVED[validateFile]', isCode: true },
      { text: ' 后', isCode: false },
    ]);
  });

  it('混大小写的普通词（PoC、validateFile）不算内部码', () => {
    expect(splitReasonSegments('缺少 PoC，方法 validateFile').every((s) => !s.isCode)).toBe(true);
  });
});
