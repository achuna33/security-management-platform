import React from 'react';
import { Button, Tooltip, Typography } from 'antd';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import { aiVerdictLabel, ENGINE_VERDICT_LABELS, matrixCellKey } from '../../../utils/nextStep';
import { isDivergentCell } from './queueModel';
import { MATRIX_AI_ROWS, MATRIX_ENGINE_COLS, MATRIX_FOOTNOTE } from './queueVocabulary';
import { numericStyle } from './queueStyles';
import type { MatrixFilter } from './queueTypes';

type VerdictMatrixProps = {
  /** `ai|engine` → 条数 */
  matrix: Record<string, number>;
  cell: MatrixFilter | null;
  onPick: (cell: MatrixFilter | null) => void;
  /** 分页模式下只读展示 */
  readOnly: boolean;
};

const ROW_HEADER_WIDTH = 128;
const COL_WIDTH = 84;

/**
 * 判定矩阵（专家出口）：行是 AI 结论，列是引擎判定，格内条数与「下一步」同源。
 * 点格子即按该「AI 结论 × 引擎判定」过滤当前列表；对角线外的分歧格用警示色描边。
 * 它只帮人定位，不改处理状态——下面固定一句说明。
 */
const VerdictMatrix: React.FC<VerdictMatrixProps> = ({ matrix, cell, onPick, readOnly }) => {
  const tokens = useThemeTokens();

  const headerStyle: React.CSSProperties = {
    fontSize: 11,
    color: tokens.color.text.tertiary,
    textAlign: 'center',
    lineHeight: '16px',
    padding: '2px 0',
    whiteSpace: 'nowrap',
  };

  return (
    <div
      style={{
        border: `1px solid ${tokens.color.border.subtle}`,
        borderRadius: tokens.radius.md,
        background: tokens.color.bg.surface,
        padding: '8px 12px 10px',
      }}
    >
      <div
        role={readOnly ? 'table' : 'grid'}
        aria-label="判定矩阵"
        style={{
          display: 'grid',
          gridTemplateColumns: `${ROW_HEADER_WIDTH}px repeat(${MATRIX_ENGINE_COLS.length}, ${COL_WIDTH}px)`,
          gap: 2,
          alignItems: 'center',
        }}
      >
        <div style={{ ...headerStyle, textAlign: 'left' }}>AI 结论 ＼ 引擎判定</div>
        {MATRIX_ENGINE_COLS.map((engine) => (
          <div key={engine} style={headerStyle}>
            {ENGINE_VERDICT_LABELS[engine]}
          </div>
        ))}
        {MATRIX_AI_ROWS.map((ai) => (
          <React.Fragment key={ai}>
            <div style={{ fontSize: 12, color: tokens.color.text.secondary, padding: '0 8px 0 0', whiteSpace: 'nowrap' }}>
              {aiVerdictLabel(ai)}
            </div>
            {MATRIX_ENGINE_COLS.map((engine) => {
              const count = matrix[matrixCellKey(ai, engine)] ?? 0;
              const selected = cell?.ai === ai && cell?.engine === engine;
              const divergent = isDivergentCell(ai, engine);
              const content = (
                <span
                  style={{
                    ...numericStyle,
                    color: count > 0 ? tokens.color.text.primary : tokens.color.text.tertiary,
                  }}
                >
                  {count}
                </span>
              );
              const style: React.CSSProperties = {
                height: 26,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                padding: 0,
                fontSize: 12,
                borderRadius: tokens.radius.sm,
                cursor: readOnly ? 'default' : 'pointer',
                border: `1px solid ${divergent ? tokens.color.status.warning : tokens.color.border.subtle}`,
                background: selected ? tokens.color.interactive.selectedBg : tokens.color.bg.muted,
                boxShadow: selected ? `inset 0 0 0 1px ${tokens.color.primary}` : 'none',
              };
              const label = `AI ${aiVerdictLabel(ai)} × 引擎 ${ENGINE_VERDICT_LABELS[engine]}：${count} 条`;
              return (
                <Tooltip key={engine} title={readOnly ? label : divergent ? `${label}（分歧格）` : label}>
                  {readOnly ? (
                    <div role="cell" style={style}>
                      {content}
                    </div>
                  ) : (
                    <button
                      type="button"
                      aria-pressed={selected}
                      aria-label={label}
                      style={style}
                      onClick={() => onPick(selected ? null : { ai, engine })}
                    >
                      {content}
                    </button>
                  )}
                </Tooltip>
              );
            })}
          </React.Fragment>
        ))}
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 8, flexWrap: 'wrap' }}>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {MATRIX_FOOTNOTE}
        </Typography.Text>
        <span style={{ flex: 1 }} />
        {cell && !readOnly && (
          <Button size="small" onClick={() => onPick(null)}>
            全部
          </Button>
        )}
      </div>
    </div>
  );
};

export default VerdictMatrix;
