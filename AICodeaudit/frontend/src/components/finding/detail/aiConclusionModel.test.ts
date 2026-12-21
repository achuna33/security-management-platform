import { describe, expect, it } from 'vitest';
import type { DefectAuditRecord } from '../../../types/defectAudit';
import { resolveNextStep } from '../../../utils/nextStep';
import type { AiCalibration } from '../../../types/finding';
import {
  AI_DISCLAIMER,
  aiPathDispositionOf,
  buildAiCardModel,
  calibrationLine,
  chainEvidenceRefs,
  describeEvidenceLocate,
  describeJudgement,
  describePathSplit,
  evidenceFileToClassName,
  reviewActionOf,
} from './aiConclusionModel';

const build = (
  record: Partial<DefectAuditRecord>,
  extra: Partial<Parameters<typeof buildAiCardModel>[0]> = {}
) => buildAiCardModel({ record: record as DefectAuditRecord, step: resolveNextStep(record), ...extra });

const pathResult = (pathId: number, conclusion: string, extra: Record<string, unknown> = {}) => ({
  pathId,
  status: 'success',
  auditTaskId: 488,
  updatedAt: '2026-11-11T00:41:00',
  aiAuditResult: JSON.stringify({ is_vulnerable: conclusion, reason: `路径 ${pathId} 的判断` }),
  ...extra,
});

/** finding 22816 实测形态：路径行为等价类组会话派生回填，依据留在代表路径（另一条漏洞行）上。 */
const derivedPathResult = () => ({
  pathId: 14654,
  status: 'saved',
  auditTaskId: 710,
  updatedAt: '2026-11-28T12:12:03.973022',
  aiAuditConclusion: '不是漏洞！',
  aiAuditResult: JSON.stringify({
    derived: true,
    derivedFrom: { pathId: 14618, defectId: 161543, groupKey: 'b5f52a2bb0aa', groupSize: 2 },
    conclusion: '不是漏洞！',
    representativeResultPreview: '{ "is_vulnerable": "不是漏洞！", …(截断，全文见派生来源路径)',
    note: '本路径与代表路径同语义组（同入口/sink/判定），结论由组会话派生回填',
  }),
});

describe('AI 结论卡的 9 种状态', () => {
  it('未审计：phase=unaudited', () => {
    expect(build({ status: 'open', proofStatus: 'PROVEN' }).phase).toBe('unaudited');
  });

  it('审计中：有路径仍在跑时 phase=in_progress，并给出进度', () => {
    const model = build(
      {
        status: 'open',
        proofStatus: 'PROVEN',
        aiAuditResult: JSON.stringify({
          decision: 'WAITING_FOR_PATHS',
          pathResults: [pathResult(1, '存在漏洞'), pathResult(2, '', { status: 'running' })],
        }),
      },
      { currentTaskId: 488 }
    );
    expect(model.phase).toBe('in_progress');
    expect(model.progress).toEqual({ done: 1, total: 2 });
  });

  it('有结论：三段（判断 / 证据 / 不确定）、置信、审计时间与任务', () => {
    const model = build(
      {
        status: 'open',
        proofStatus: 'PROVEN',
        aiAuditResult: JSON.stringify({
          is_vulnerable: '存在漏洞',
          confidence: 0.86,
          reason: '文件名未校验即进入摘要',
          evidence: ['MD5Util.java L16 使用 MD5', 'digest 被上传接口调用'],
          uncertainties: ['未找到上游全局白名单'],
          fix_suggestions: '改用 SHA-256',
          call_stack_details: [
            { file_path: 'com/x/MD5Util.java', function_name: 'digest', code_snippet: 'MessageDigest.getInstance("MD5")' },
          ],
          audit_time: '2026-11-11 00:41',
        }),
      },
      { currentTaskId: 500 }
    );
    expect(model.phase).toBe('concluded');
    expect(model.confidenceText).toBe('置信 86%');
    expect(model.reason).toBe('文件名未校验即进入摘要');
    expect(model.evidence.map((item) => item.text)).toEqual(['MD5Util.java L16 使用 MD5', 'digest 被上传接口调用']);
    expect(model.uncertainties).toEqual(['未找到上游全局白名单']);
    expect(model.auditedAt).toBe('2026-11-11 00:41');
    expect(model.evidenceRefs[0]).toMatchObject({ file: 'com/x/MD5Util.java', functionName: 'digest' });
  });

  it('模型没有报告置信度时不编造', () => {
    expect(build({ status: 'open', aiAuditResult: JSON.stringify({ is_vulnerable: '存在漏洞' }) }).confidenceText).toBeNull();
    expect(build({ status: 'open', aiAuditResult: JSON.stringify({ is_vulnerable: '存在漏洞', confidence: '高' }) }).confidenceText).toBe('置信高');
    expect(build({ status: 'open', aiAuditResult: JSON.stringify({ is_vulnerable: '存在漏洞', confidence: '92%' }) }).confidenceText).toBe('置信 92%');
  });

  it('需人工复核：复核原因取中文五桶并给出可执行动作', () => {
    const base = { status: 'open', proofStatus: 'PROVEN', aiAuditResult: JSON.stringify({ is_vulnerable: '需要人工复核' }) };
    expect(build({ ...base, reviewReasonCode: 'SUPPLEMENT_UNRESOLVED[validateFile]' }).reviewAction).toEqual({ key: 'reaudit', label: '补码重审' });
    expect(build({ ...base, reviewReasonCode: 'EVIDENCE_INCOMPLETE' }).reviewAction).toEqual({ key: 'reaudit', label: '补码重审' });
    expect(build({ ...base, reviewReasonCode: 'MODEL_UNCERTAIN_NOT_TERMINAL' }).reviewAction).toEqual({ key: 'human', label: '人工判断' });
    expect(build({ ...base, reviewReasonCode: 'PATH_AUDIT_FAILED[STREAM_ERROR]' }).reviewAction).toEqual({ key: 'reaudit', label: '重审' });
    expect(build({ ...base, reviewReasonCode: 'CONCLUSION_UNPARSEABLE' }).reviewAction).toEqual({ key: 'reaudit', label: '重审' });
    expect(build({ ...base, reviewReasonCode: 'PATH_AUDIT_FAILED[STREAM_ERROR]' }).reviewBucket).toBe('infra');
  });

  it('与引擎相反：AI 存在漏洞 × 引擎已净化 / 不可达；AI 不是漏洞 × 引擎已证明 / 候选', () => {
    const vulnerable = { status: 'open', aiAuditResult: JSON.stringify({ is_vulnerable: '存在漏洞' }) };
    expect(build({ ...vulnerable, proofStatus: 'SANITIZED' }).engineOpposite).toBe(true);
    expect(build({ ...vulnerable, proofStatus: 'NOT_REACHABLE' }).engineOpposite).toBe(true);
    expect(build({ ...vulnerable, proofStatus: 'PROVEN' }).engineOpposite).toBe(false);
    const notVulnerable = { status: 'open', aiAuditResult: JSON.stringify({ is_vulnerable: '不是漏洞' }) };
    expect(build({ ...notVulnerable, proofStatus: 'PROVEN' }).engineOpposite).toBe(true);
    expect(build({ ...notVulnerable, proofStatus: 'CANDIDATE' }).engineOpposite).toBe(true);
    expect(build({ ...notVulnerable, proofStatus: 'SANITIZED' }).engineOpposite).toBe(false);
  });

  it('与人工相反：人工已确认而 AI 不是漏洞 / 人工误报而 AI 存在漏洞', () => {
    expect(build({ status: 'confirmed', aiAuditResult: JSON.stringify({ is_vulnerable: '不是漏洞' }) }).humanOpposite).toBe(true);
    expect(build({ status: 'false_positive', aiAuditResult: JSON.stringify({ is_vulnerable: '存在漏洞' }) }).humanOpposite).toBe(true);
    expect(build({ status: 'confirmed', aiAuditResult: JSON.stringify({ is_vulnerable: '存在漏洞' }) }).humanOpposite).toBe(false);
  });

  it('路径间不一致：「3 条路径中 2 条确认、1 条已否决」；一致时不给这句话', () => {
    const model = build({
      status: 'open',
      proofStatus: 'PROVEN',
      aiAuditResult: JSON.stringify({
        decision: 'ANY_PATH_VULNERABLE',
        pathResults: [pathResult(1, '存在漏洞'), pathResult(2, '不是漏洞'), pathResult(3, '存在漏洞')],
      }),
    });
    expect(model.pathNote).toBe('3 条路径中 2 条确认、1 条已否决');
    expect(model.paths.map((path) => path.disposition)).toEqual(['confirmed', 'refuted', 'confirmed']);
    const consistent = build({
      status: 'open',
      aiAuditResult: JSON.stringify({ pathResults: [pathResult(1, '存在漏洞'), pathResult(2, '存在漏洞')] }),
    });
    expect(consistent.pathNote).toBeNull();
    expect(describePathSplit([])).toBeNull();
  });

  it('AI 已否决是 AI 的结论，不会被归成净化切断；豁免、失败、跳过、未处置各有归类', () => {
    expect(aiPathDispositionOf('不是漏洞', 'success')).toBe('refuted');
    expect(aiPathDispositionOf('不适用（第三方代码豁免）', 'skipped', 'EXEMPT')).toBe('exempt');
    expect(aiPathDispositionOf(null, 'failed')).toBe('failed');
    expect(aiPathDispositionOf(null, 'skipped')).toBe('skipped');
    expect(aiPathDispositionOf('还不确定', 'success')).toBe('uncertain');
    expect(aiPathDispositionOf(null, 'success')).toBe('unknown');
  });

  it('第三方代码豁免：exempt 标记', () => {
    expect(build({ status: 'open', aiAuditConclusion: '不适用（第三方代码豁免）' }).exempt).toBe(true);
  });

  it('派生回填（finding 22816 实测）：三段为空时给出继承来源，不算「AI 未给出判断依据」', () => {
    const model = build({
      status: 'open',
      proofStatus: 'PROVEN',
      aiAuditResult: JSON.stringify({
        is_vulnerable: '不是漏洞！',
        decision: 'ALL_PATHS_NOT_VULNERABLE',
        pathResults: [derivedPathResult()],
      }),
    });
    expect(model.phase).toBe('concluded');
    expect(model.derived).toEqual({
      fromPathId: 14618,
      fromDefectId: 161543,
      groupSize: 2,
      note: '本路径与代表路径同语义组（同入口/sink/判定），结论由组会话派生回填',
    });
    // 三段确实为空（依据在代表路径上，本行未复制）——由卡片侧改写为继承说明
    expect(model.reason).toBeNull();
    expect(model.evidence).toEqual([]);
    expect(model.paths[0].derived).toBe(true);
    expect(model.paths[0].derivedFromPathId).toBe(14618);
  });

  it('代表路径就在 pathResults 里时三段取代表内容，不再标派生', () => {
    const model = build({
      status: 'open',
      proofStatus: 'PROVEN',
      aiAuditResult: JSON.stringify({
        decision: 'ANY_PATH_VULNERABLE',
        pathResults: [
          pathResult(1, '存在漏洞'),
          derivedPathResult(),
        ],
      }),
    });
    expect(model.derived).toBeNull();
    expect(model.reason).toBe('路径 1 的判断');
    expect(model.paths[1].derived).toBe(true);
  });

  it('结论可能过期：结论基于任务 #488，漏洞在任务 #500 再次报出；任务相同或未知都不判', () => {
    const aggregated = {
      status: 'open',
      proofStatus: 'PROVEN',
      aiAuditResult: JSON.stringify({ pathResults: [pathResult(1, '存在漏洞')] }),
    };
    expect(build(aggregated, { currentTaskId: 500 }).stale).toEqual({ auditedTaskId: 488, currentTaskId: 500 });
    expect(build(aggregated, { currentTaskId: 488 }).stale).toBeNull();
    expect(build(aggregated).stale).toBeNull();
    // 行上没有 pathResults 时用台账轻字段兜底
    const light = { status: 'open', proofStatus: 'PROVEN', aiAuditConclusion: '存在漏洞' };
    expect(build(light, { currentTaskId: 500, ledgerAuditedTaskId: 488 }).stale).toEqual({ auditedTaskId: 488, currentTaskId: 500 });
  });

  it('结论可能过期：后端算了 conclusionStale 时以后端为准（同一个代码包不算过期），旧后端没下发时才按任务号比', () => {
    const aggregated = {
      status: 'open',
      proofStatus: 'PROVEN',
      aiAuditResult: JSON.stringify({ pathResults: [pathResult(1, '存在漏洞')] }),
    };
    // 任务号上看是过期（488 < 500），但后端说两个任务是同一个代码包：不标
    expect(build(aggregated, { currentTaskId: 500, ledgerConclusionStale: false }).stale).toBeNull();
    // 后端说换了代码包：标
    expect(build(aggregated, { currentTaskId: 500, ledgerConclusionStale: true }).stale).toEqual({ auditedTaskId: 488, currentTaskId: 500 });
    // 旧后端不下发（null）：按任务号比
    expect(build(aggregated, { currentTaskId: 500, ledgerConclusionStale: null }).stale).toEqual({ auditedTaskId: 488, currentTaskId: 500 });
    // 没有可比的当前任务：不标
    expect(build(aggregated, { ledgerConclusionStale: true }).stale).toBeNull();
  });

  it('只有结论短字段、没有审计全文时如实标记', () => {
    const model = build({ status: 'open', aiAuditConclusion: '存在漏洞' });
    expect(model.fullTextMissing).toBe(true);
    expect(model.phase).toBe('concluded');
  });

  it('复核动作在非「需人工判断」时不给；链级处置证据引用自带行号', () => {
    expect(reviewActionOf(null)).toBeNull();
    expect(build({ status: 'confirmed', aiAuditResult: JSON.stringify({ is_vulnerable: '需要人工复核' }) }).reviewAction).toBeNull();
    expect(
      chainEvidenceRefs([{ chainId: 'c1', evidenceRefs: [{ file: 'A.java', lineStart: 16, lineEnd: 18 }] }, { chainId: 'c2' }])
    ).toEqual([
      { key: 'chain-c1-0', file: 'A.java', functionName: null, snippet: null, description: null, line: 16, lineEnd: 18, chainId: 'c1' },
    ]);
  });

  it('证据文件路径转类全名：Java 源码路径按类名取源码，其它路径原样保留', () => {
    expect(evidenceFileToClassName('org/jeecg/modules/jmreport/desreport/util/i.java')).toBe(
      'org.jeecg.modules.jmreport.desreport.util.i'
    );
    expect(evidenceFileToClassName('/jimu-module/src/main/java/org/jeecg/a/b.java')).toBe('org.jeecg.a.b');
    expect(evidenceFileToClassName('src/main/java/com/x/Y.java')).toBe('com.x.Y');
    // 已经是类全名、或非 Java 文件：不转换（返回 null，调用方按原样使用）
    expect(evidenceFileToClassName('org.jeecg.modules.jmreport.desreport.util.i')).toBeNull();
    expect(evidenceFileToClassName('jimureport/src/main/resources/application.yml')).toBeNull();
    expect(evidenceFileToClassName('')).toBeNull();
    expect(evidenceFileToClassName(null)).toBeNull();
  });

  it('链级证据的定位说明写明行号口径，不假装按行号高亮', () => {
    expect(describeEvidenceLocate({ line: 8, lineEnd: 9 }, 'a')).toBe(
      'AI 引用 L8-9 是它读到的片段内的行号，与这里显示的源码不逐行对应，未按行号高亮；已打开所在类并定位到链节点方法 a 的声明行'
    );
    expect(describeEvidenceLocate({ line: 19, lineEnd: 19 }, null)).toBe(
      'AI 引用 L19 是它读到的片段内的行号，与这里显示的源码不逐行对应，未按行号高亮；已打开所在类（本链没有落在该类的节点，未定位到方法）'
    );
    expect(describeEvidenceLocate({ line: null, lineEnd: null }, 'run')).toMatch(/^证据不带可用的行号；/);
  });

  it('固定文案不折叠', () => {
    expect(AI_DISCLAIMER).toBe('AI 结论辅助判断，高危需人工终审。');
  });
});

describe('一致率一行（calibrationLine）', () => {
  const calibration: AiCalibration = {
    projectId: 7,
    windowDays: 30,
    minSamples: 30,
    overall: { samples: 120, agree: 66, rate: 0.55 },
    byVerdict: { vulnerable: { samples: 58, agree: 36, rate: 0.62 } },
    byType: [{ type: 'SQL_INJECTION', label: 'SQL注入漏洞', samples: 40, agree: 28, rate: null }],
  };

  it('没有终局结论的方向不谈一致率', () => {
    expect(calibrationLine(calibration, { vulnType: 'SQL_INJECTION', ai: 'uncertain' })).toBeNull();
    expect(calibrationLine(calibration, { vulnType: 'SQL_INJECTION', ai: 'unaudited' })).toBeNull();
    expect(calibrationLine(calibration, { vulnType: 'SQL_INJECTION', ai: 'exempt' })).toBeNull();
    expect(calibrationLine(null, { vulnType: 'SQL_INJECTION', ai: 'vulnerable' })).toBeNull();
  });

  it('后端没给 rate 但样本够时按 agree/samples 算；窗口缺省按 30 天', () => {
    // 同方向没有样本 → 同类型（40 条，rate 为 null）→ 用 28/40 算出 70%
    const line = calibrationLine(calibration, { vulnType: 'SQL_INJECTION', ai: 'not_vulnerable' });
    expect(line).toEqual({ kind: 'rate', text: '一致率 · 近 30 天 · SQL注入漏洞（不分结论方向）：AI 与人工一致 70%（n=40）' });
    expect(calibrationLine({ ...calibration, windowDays: 0 }, { ai: 'vulnerable' })?.text).toContain('近 30 天');
  });

  it('类型没有中文名时写「本类型」；全部样本为 0 不显示', () => {
    const unknownType = calibrationLine(
      { ...calibration, byType: [{ type: 'X_Y_Z_UNKNOWN', samples: 40, agree: 20, rate: 0.5 }] },
      { vulnType: 'X_Y_Z_UNKNOWN', ai: 'not_vulnerable' }
    );
    expect(unknownType?.text).toContain('本类型（不分结论方向）：AI 与人工一致 50%（n=40）');
    // 后端在没有规则名映射时把类型码原样放进 label：仍按前端词表换成中文名
    const codeAsLabel = calibrationLine(
      { ...calibration, byType: [{ type: 'SQL_INJECTION', label: 'SQL_INJECTION', samples: 40, agree: 28, rate: null }] },
      { vulnType: 'SQL_INJECTION', ai: 'not_vulnerable' }
    );
    expect(codeAsLabel?.text).toContain('SQL注入漏洞（不分结论方向）');
    const empty = { ...calibration, overall: { samples: 0, agree: 0, rate: null }, byVerdict: {}, byType: [] };
    expect(calibrationLine(empty, { vulnType: 'SQL_INJECTION', ai: 'vulnerable' })).toBeNull();
  });
});

/**
 * 「判断」段缺席（2026-12-17 现网项目 64 的 #162692）：回答里没有 reason / 原因字段，但污点源证据、
 * Sink 可达证据、净化分析三段都在，页面却写「AI 未给出判断依据」。
 */
describe('describeJudgement：没有「判断」段时不说「未给出」', () => {
  const buildadmin = () => build({
    status: 'open',
    proofStatus: 'PROVEN',
    aiAuditResult: JSON.stringify({
      is_vulnerable: '存在漏洞！',
      taint_source_ok: '未知',
      taint_source_evidence: '本类型按秘密存在性三问判定，第1问 secret_realness=成立：config/buildadmin.php:45',
      reaches_sink_ok: '未知',
      reaches_sink_evidence: '第2问 credential_usage=成立：该 key 被用作认证凭证体系的加密密钥',
      no_effective_sanitizer_ok: '未知',
      sanitizer_evidence: '第3问 exposure_context=成立：值随公开开源仓库发布',
      propagation_path: "config/buildadmin.php:45('token.key') → app/common/library/Token.php:103 Config::get('buildadmin.token.key')",
      fix_suggestions: '移除仓库内出厂默认密钥',
    }),
  });

  it('回答里有传播路径：「判断」列传播路径，并说明没有单独的判断段', () => {
    const view = describeJudgement(buildadmin());
    expect(view.text).toContain("config/buildadmin.php:45('token.key') → app/common/library/Token.php:103");
    expect(view.note).toBe('回答里没有单独的「判断」段，这里列出模型给出的传播路径；依据见下方证据');
    expect(view.empty).toBe(false);
  });

  it('只有证据：「判断」指向证据段，点名证据类型', () => {
    const model = build({
      status: 'open',
      aiAuditResult: JSON.stringify({
        is_vulnerable: '存在漏洞',
        taint_source_evidence: '源在请求参数', reaches_sink_evidence: '汇在 SQL 拼接', sanitizer_evidence: '无净化',
      }),
    });
    expect(model.propagationPath).toBeNull();
    const view = describeJudgement(model);
    expect(view.text).toBeNull();
    expect(view.note).toBe('回答里没有单独的「判断」段，依据写在下方证据里（污点源证据 / Sink 可达证据 / 净化分析）');
    expect(view.empty).toBe(false);
  });

  it('有判断原文时原样给，不加说明；什么都没有才算空', () => {
    const withReason = build({ status: 'open', aiAuditResult: JSON.stringify({ is_vulnerable: '存在漏洞', reason: '文件名未校验' }) });
    expect(describeJudgement(withReason)).toEqual({ text: '文件名未校验', note: null, empty: false });
    expect(describeJudgement(build({ status: 'open', aiAuditResult: JSON.stringify({ is_vulnerable: '存在漏洞' }) })))
      .toEqual({ text: null, note: null, empty: true });
  });
});
