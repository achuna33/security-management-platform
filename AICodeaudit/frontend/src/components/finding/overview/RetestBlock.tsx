import React from 'react';
import { Button, Typography } from 'antd';
import type { RetestSummary } from '../../../types/finding';
import { trackUsageEvent } from '../../../api/findings';
import { useRetestSummary } from './overviewData';
import {
  RETEST_FIXED_SENTENCE,
  RETEST_UNDETERMINED_SENTENCE,
  buildRetestCsv,
  downloadTextFile,
} from './overviewModel';
import { useOverviewStyles } from './overviewStyles';
import RetestConclusionDrawer from './RetestConclusionDrawer';

export type RetestBlockProps = {
  projectId: number;
  taskId: number | null;
  /** 页签是否激活；false 时不加载。 */
  active: boolean;
  onOpenGroup?: (group: string) => void;
  onOpenAudit?: (target: { findingId: number; snapshotId?: number | null }) => void;
  severityLabelOf?: (severity?: string | null) => string;
  /** 概览据此把结论单传给版本对比抽屉（顶部挂「本次为复测」标签）。 */
  onSummary?: (summary: RetestSummary | null) => void;
};

/**
 * ④ 复测：仅当本次扫描真的验证了已发起复测的漏洞（total > 0）时出现。
 * 三态计数 + 「看结论单」「去确认」「导出复测结论」三个动作；
 * 接口失败降级为一行"取不到：原因"加重试，绝不显示无说明的 0。
 */
export default function RetestBlock(props: RetestBlockProps): React.JSX.Element {
  const { projectId, taskId, active, onOpenGroup, onOpenAudit, severityLabelOf, onSummary } = props;
  const styles = useOverviewStyles();
  const retest = useRetestSummary({ projectId, taskId, active });
  const [drawerOpen, setDrawerOpen] = React.useState(false);

  const summary = retest.data ?? null;
  React.useEffect(() => {
    onSummary?.(summary);
  }, [summary, onSummary]);

  if (!active || retest.loading) {
    return <></>;
  }

  if (retest.error != null && !summary) {
    return (
      <section style={styles.section}>
        <div style={styles.inline}>
          <Typography.Text type="secondary" style={styles.muted}>
            复测结论取不到：{retest.errorReason ?? '未知原因'}
          </Typography.Text>
          <Button size="small" onClick={retest.reload}>
            重试
          </Button>
        </div>
      </section>
    );
  }

  // 没有名单（本次不是复测、或名单为空）不显示区块
  if (!summary || summary.total <= 0) {
    return <></>;
  }

  const openDrawer = (): void => {
    setDrawerOpen(true);
    trackUsageEvent({ type: 'retest_conclusion_open', projectId, taskId });
  };

  return (
    <section style={styles.section} data-testid="retest-block">
      <div style={styles.sectionHead}>
        <span style={styles.index}>④</span>
        <h3 style={styles.sectionTitle}>复测 · 本次扫描验证了 {summary.total} 条</h3>
      </div>
      <div style={{ ...styles.inline, marginBottom: 8 }}>
        <Typography.Text style={styles.muted}>
          未再检出 <span style={{ ...styles.num, ...styles.numSmall }}>{summary.notDetected}</span> → 已进入待复核修复
        </Typography.Text>
        <span style={styles.bar} />
        <Typography.Text style={{ ...styles.muted, ...(summary.detected > 0 ? styles.warn : {}) }}>
          再次检出 <span style={{ ...styles.num, ...styles.numSmall }}>{summary.detected}</span> ⚠
        </Typography.Text>
        <span style={styles.bar} />
        <Typography.Text style={styles.muted}>
          无法判定 <span style={{ ...styles.num, ...styles.numSmall }}>{summary.undetermined}</span>
        </Typography.Text>
      </div>
      {/* 固定一句不折叠：复测只回答"这次有没有再检出"，不替人下"已修复"的结论 */}
      <Typography.Text type="secondary" style={{ ...styles.muted, display: 'block', marginBottom: 6 }} data-testid="retest-fixed-sentence">
        {RETEST_FIXED_SENTENCE}
      </Typography.Text>
      {summary.undetermined > 0 && (
        <Typography.Text type="secondary" style={{ ...styles.muted, display: 'block', marginBottom: 6 }}>
          无法判定的 {summary.undetermined} 条仍在待复测：{RETEST_UNDETERMINED_SENTENCE}
        </Typography.Text>
      )}
      <div style={styles.inline}>
        <Button size="small" type="primary" onClick={openDrawer}>
          看结论单
        </Button>
        {onOpenGroup && (
          <Button size="small" onClick={() => onOpenGroup('pending_reverify')}>
            去确认
          </Button>
        )}
        {severityLabelOf && (
          <Button
            size="small"
            onClick={() =>
              downloadTextFile(`复测结论-任务${summary.taskId ?? ''}.csv`, buildRetestCsv(summary, severityLabelOf))
            }
          >
            导出复测结论
          </Button>
        )}
        <RetestConclusionDrawer
          open={drawerOpen}
          onClose={() => setDrawerOpen(false)}
          projectId={projectId}
          summary={summary}
          severityLabelOf={severityLabelOf}
          onOpenAudit={onOpenAudit}
          onUrge={onOpenGroup ? () => onOpenGroup('follow_up') : undefined}
          onOpenReverify={onOpenGroup ? () => onOpenGroup('pending_reverify') : undefined}
        />
      </div>
    </section>
  );
}
