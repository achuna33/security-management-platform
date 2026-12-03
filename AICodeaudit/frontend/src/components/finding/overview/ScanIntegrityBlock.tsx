import React, { useState } from 'react';
import { Button, Collapse, Skeleton, Tag, Tooltip, Typography } from 'antd';
import { analysisEngineLabel } from '../../../utils/analysisEngine';
import { formatScanErrorMessage, formatStageForTaskList, formatTaskStatusLabel } from '../../../utils/scanTaskProgress';
import { useOverviewStyles } from './overviewStyles';
import {
  INTEGRITY_MISSING_TEXT,
  INTEGRITY_PRINCIPLE,
  humanizeTechnicalText,
  scanTaskState,
  type IntegrityCategory,
  type IntegrityItem,
  type IntegrityModel,
  type ScanWarning,
} from './overviewModel';

export type ScanIntegrityTask = {
  id: number;
  status?: string | null;
  engine?: string | null;
  errorMessage?: string | null;
  progressPercent?: number | null;
  progressStage?: string | null;
};

export type ScanIntegrityBlockProps = {
  /** 任务还在取、且尚无数据。 */
  loading: boolean;
  /** 任务或任务列表取不到的原因（用户语言）；有值时优先于"未找到任务"。 */
  loadError: string | null;
  task: ScanIntegrityTask | null;
  /** 任务成功完成时的完整性模型；其它状态下为 null。 */
  integrity: IntegrityModel | null;
  /** 入口巡检批次取不到的原因：覆盖缺口这一类此时无从判断。 */
  patrolError: string | null;
  onRetry: () => void;
  onRetryPatrol: () => void;
};

const SUMMARY_ITEM_CAP = 4;

const itemText = (item: IntegrityItem): string =>
  item.count != null && item.unit ? `${item.label}，${item.count} ${item.unit}` : item.label;

const SEVERITY_TEXT: Record<string, string> = { ERROR: '错误', WARNING: '警示', WARN: '警示', INFO: '参考', MEDIUM: '警示' };

const mono = { fontFamily: 'var(--font-mono, ui-monospace, monospace)' };

const WarningLine = ({ warning, index }: { warning: ScanWarning; index: number }): React.JSX.Element => (
  <div key={`${warning.code ?? 'warning'}-${index}`} style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'baseline', gap: 8, padding: '3px 0' }}>
    <span style={{ ...mono, fontSize: 11 }}>{warning.code || '（无告警码）'}</span>
    {warning.stage && <Tag style={{ margin: 0, fontSize: 11, lineHeight: '16px' }}>{warning.stage}</Tag>}
    {warning.severity && (
      <Tag style={{ margin: 0, fontSize: 11, lineHeight: '16px' }}>
        {SEVERITY_TEXT[String(warning.severity).toUpperCase()] ?? warning.severity}
      </Tag>
    )}
    <Typography.Text type="secondary" style={{ fontSize: 12, wordBreak: 'break-word', flex: '1 1 240px' }}>
      {warning.message ? humanizeTechnicalText(warning.message) : '（引擎没有给出说明）'}
    </Typography.Text>
    {warning.count != null && warning.count > 1 && (
      <Typography.Text type="secondary" style={{ fontSize: 12, flex: 'none' }}>
        共 {warning.count} 项
      </Typography.Text>
    )}
  </div>
);

const TooltipTag = ({ title, children }: { title: string; children: React.ReactNode }): React.JSX.Element => {
  const styles = useOverviewStyles();
  return (
    <Tooltip title={title}>
      <Tag color="warning" style={styles.tag}>
        {children}
      </Tag>
    </Tooltip>
  );
};

const CategoryDetail = ({ category }: { category: IntegrityCategory }): React.JSX.Element => {
  const styles = useOverviewStyles();
  return (
    <div style={{ padding: '6px 0' }}>
      <Typography.Text strong style={{ fontSize: 12 }}>
        {category.label}
      </Typography.Text>
      <Typography.Text type="secondary" style={{ ...styles.tertiary, marginLeft: 8 }}>
        {category.description}
      </Typography.Text>
      {category.items.map((item) => (
        <div key={item.key} style={{ display: 'flex', flexWrap: 'wrap', gap: 8, padding: '3px 0 3px 12px' }}>
          <Typography.Text style={{ fontSize: 12 }}>{itemText(item)}</Typography.Text>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {item.hint}
          </Typography.Text>
        </div>
      ))}
    </div>
  );
};

/**
 * ① 扫描完整性：回答"扫全了吗"。告警归并成用户能理解的几类，每类给计数；
 * 固定一句"未分析的范围不能当作没有漏洞。"不折叠；引擎不产出"已分析文件数"，所以不显示文件比例。
 */
export default function ScanIntegrityBlock(props: ScanIntegrityBlockProps): React.JSX.Element {
  const { loading, loadError, task, integrity, patrolError, onRetry, onRetryPatrol } = props;
  const styles = useOverviewStyles();
  const [expanded, setExpanded] = useState(false);

  const principle = <Typography.Text style={{ ...styles.principle, fontSize: 12 }}>{INTEGRITY_PRINCIPLE}</Typography.Text>;
  const taskMeta = (
    <Typography.Text type="secondary" style={styles.tertiary}>
      任务 #{task?.id}
      {task?.engine ? ` · ${analysisEngineLabel(task.engine)}` : ''}
    </Typography.Text>
  );

  let body: React.ReactNode;

  if (loading && !task) {
    body = (
      <div style={{ ...styles.inline, gap: 16 }}>
        <Skeleton active paragraph={false} title={{ width: 220 }} />
        {principle}
      </div>
    );
  } else if (!task) {
    body = (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
        <Typography.Text>{loadError ? `完整性信息取不到。${loadError}` : INTEGRITY_MISSING_TEXT.noTask}</Typography.Text>
        <Typography.Text type="secondary" style={styles.muted}>
          {loadError
            ? '取不到任务就没有完整性结论，不能据此认为扫描完整。'
            : '该项目还没有可用的扫描任务；发起一次扫描后，这里会给出完整性结论。'}
        </Typography.Text>
        <div>
          <Button size="small" style={styles.link} onClick={onRetry}>
            重试
          </Button>
        </div>
        {principle}
      </div>
    );
  } else {
    const state = scanTaskState(task);
    if (state === 'success' && integrity) {
      const items = integrity.categories.flatMap((category) => category.items);
      const summaryLine = items.slice(0, SUMMARY_ITEM_CAP).map(itemText).join(' · ');
      const more = Math.max(0, items.length - SUMMARY_ITEM_CAP);
      const tag =
        integrity.status === 'partial' ? (
          <Tag color="warning" style={styles.tag}>
            {integrity.headline}
          </Tag>
        ) : integrity.status === 'failed' ? (
          <Tag color="error" style={styles.tag}>
            {integrity.headline}
          </Tag>
        ) : integrity.status === 'unknown' ? (
          <Tag style={styles.tag}>{integrity.headline}</Tag>
        ) : null;

      body = (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <div style={styles.inline}>
            {tag}
            {integrity.status === 'complete' && <Typography.Text>{integrity.headline}</Typography.Text>}
            {(integrity.truncated || integrity.unparsable) && (
              <TooltipTag title={integrity.unparsable ? '结果摘要无法解析' : '结果摘要超出保存上限，被裁剪过'}>
                详情不完整
              </TooltipTag>
            )}
            {taskMeta}
          </div>
          {integrity.subline && (
            <Typography.Text type="secondary" style={styles.muted}>
              {integrity.subline}
            </Typography.Text>
          )}
          {summaryLine && (
            <Typography.Text style={styles.muted}>
              {summaryLine}
              {more > 0 ? ` · 另有 ${more} 类，见明细` : ''}
            </Typography.Text>
          )}
          {integrity.notComparable && <Typography.Text style={styles.muted}>{integrity.notComparable.text}</Typography.Text>}
          {patrolError && (
            <span style={{ ...styles.inline }}>
              <Typography.Text type="secondary" style={styles.muted}>
                入口巡检的覆盖情况取不到：{patrolError}；"覆盖缺口"这一类无从判断。
              </Typography.Text>
              <Button size="small" type="link" style={styles.link} onClick={onRetryPatrol}>
                重试
              </Button>
            </span>
          )}
          <span style={{ ...styles.inline, marginTop: 2 }}>
            {principle}
            <Button size="small" type="link" style={styles.link} onClick={() => setExpanded((value) => !value)}>
              {expanded ? '收起明细' : '查看明细'}
            </Button>
          </span>
          <Collapse
            ghost
            size="small"
            activeKey={expanded ? ['categories', 'technical'] : []}
            onChange={(keys) => setExpanded(Array.isArray(keys) ? keys.length > 0 : Boolean(keys))}
            items={[
              {
                key: 'categories',
                label: (
                  <Typography.Text style={{ fontSize: 12 }}>
                    未完成项{items.length > 0 ? `（${items.length} 类）` : ''}
                  </Typography.Text>
                ),
                children:
                  items.length > 0 ? (
                    integrity.categories.map((category) => <CategoryDetail key={category.key} category={category} />)
                  ) : (
                    <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                      {integrity.subline ?? '引擎标记为部分完成，但没有给出具体是哪一部分没有完成。'}
                    </Typography.Text>
                  ),
              },
              {
                key: 'technical',
                label: (
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                    技术细节{integrity.warnings.length > 0 ? `（${integrity.warnings.length} 条）` : ''}
                  </Typography.Text>
                ),
                children: (
                  <>
                    {integrity.warnings.length === 0 ? (
                      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                        引擎没有留下告警明细。
                      </Typography.Text>
                    ) : (
                      integrity.warnings.map((warning, index) => <WarningLine key={`${warning.code ?? 'w'}-${index}`} warning={warning} index={index} />)
                    )}
                    {integrity.warningsMayBeTrimmed && (
                      <Typography.Text type="secondary" style={{ ...styles.tertiary, display: 'block', paddingTop: 4 }}>
                        告警明细最多保留 20 条，超出部分没有列出。
                      </Typography.Text>
                    )}
                    {integrity.infoWarnings.length > 0 && (
                      <Typography.Text type="secondary" style={{ ...styles.tertiary, display: 'block', paddingTop: 4 }}>
                        其中参考信息（不影响完整性判断）{integrity.infoWarnings.length} 条。
                      </Typography.Text>
                    )}
                  </>
                ),
              },
            ]}
          />
        </div>
      );
    } else if (state === 'running' || state === 'pending') {
      const stage = formatStageForTaskList(task.progressStage ?? undefined, task.engine ?? null);
      body = (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <div style={styles.inline}>
            <Tag color="processing" style={styles.tag}>
              {state === 'pending' ? '扫描待执行' : '扫描进行中'}
            </Tag>
            {taskMeta}
            {(task.progressPercent != null || stage) && (
              <Typography.Text style={styles.muted}>
                {task.progressPercent != null ? `已完成 ${task.progressPercent}%` : ''}
                {task.progressPercent != null && stage ? ' · ' : ''}
                {stage}
              </Typography.Text>
            )}
          </div>
          <Typography.Text type="secondary" style={styles.muted}>
            扫描还没有完成，现在没有可用的结果。
          </Typography.Text>
          {principle}
        </div>
      );
    } else {
      const cancelled = state === 'cancelled';
      const stateLabel = formatTaskStatusLabel(task.status ?? '');
      const headline = state === 'failed' ? '扫描失败' : cancelled ? '扫描已取消' : `扫描任务${stateLabel && stateLabel !== '—' ? stateLabel : '已结束'}`;
      const reason = cancelled ? '任务已停止，本次扫描作废；可重新发起扫描。' : formatScanErrorMessage(task.errorMessage);
      body = (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <div style={styles.inline}>
            <Tag color={state === 'failed' ? 'error' : 'default'} style={styles.tag}>
              {headline}
            </Tag>
            {taskMeta}
          </div>
          <Typography.Text type="secondary" style={styles.muted}>
            {state === 'failed' ? '失败原因：' : ''}
            {reason}
          </Typography.Text>
          {principle}
        </div>
      );
    }
  }

  return (
    <section style={styles.section}>
      <div style={styles.sectionHead}>
        <span style={styles.index}>①</span>
        <h3 style={styles.sectionTitle}>扫描完整性</h3>
      </div>
      {body}
    </section>
  );
}
