import React, { useMemo, useState } from 'react';
import { Button, Dropdown } from 'antd';
import { DownOutlined } from '@ant-design/icons';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import type { GroupOption } from './queueModel';
import { FOLDED_GROUPS_LABEL } from './queueVocabulary';
import { numericStyle } from './queueStyles';

type GroupMenuProps = {
  options: GroupOption[];
  selectedKey: string;
  onSelect: (option: GroupOption) => void;
};

/**
 * 分组下拉：每组带条数与一句说明（说明来自共享的「下一步」说明词表，让人能反驳分组依据）。
 * 「通报后待跟进 / 已结案」默认收起，只留一个带计数的展开入口——未展示的条目必须给计数。
 */
const GroupMenu: React.FC<GroupMenuProps> = ({ options, selectedKey, onSelect }) => {
  const tokens = useThemeTokens();
  const [open, setOpen] = useState(false);
  const [showFolded, setShowFolded] = useState(false);

  const active = options.find((option) => option.key === selectedKey) ?? null;
  const queueOptions = useMemo(() => options.filter((option) => !option.folded), [options]);
  const foldedOptions = useMemo(() => options.filter((option) => option.folded), [options]);
  const foldedVisible = showFolded || Boolean(active?.folded);
  const foldedCount = foldedOptions.reduce((sum, option) => sum + option.count, 0);

  const pick = (option: GroupOption): void => {
    onSelect(option);
    setOpen(false);
  };

  const rowStyle = (isActive: boolean): React.CSSProperties => ({
    padding: '7px 12px',
    cursor: 'pointer',
    background: isActive ? tokens.color.interactive.selectedBg : 'transparent',
    borderLeft: `2px solid ${isActive ? tokens.color.primary : 'transparent'}`,
  });

  const renderOption = (option: GroupOption): React.ReactNode => (
    <div
      key={option.key}
      role="menuitem"
      aria-current={option.key === selectedKey ? 'true' : undefined}
      style={rowStyle(option.key === selectedKey)}
      onClick={() => pick(option)}
      onKeyDown={(event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          pick(option);
        }
      }}
      tabIndex={0}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', gap: 16 }}>
        <span
          style={{
            color: option.key === selectedKey ? tokens.color.primary : tokens.color.text.primary,
            fontWeight: option.key === selectedKey ? 600 : 500,
          }}
        >
          {option.label}
        </span>
        <span style={{ ...numericStyle, color: tokens.color.text.secondary }}>{option.count}</span>
      </div>
      <div style={{ fontSize: 12, lineHeight: '18px', color: tokens.color.text.tertiary }}>{option.description}</div>
    </div>
  );

  const panel = (
    <div
      role="menu"
      style={{
        width: 316,
        padding: 4,
        background: tokens.color.bg.elevated,
        border: `1px solid ${tokens.color.border.default}`,
        borderRadius: tokens.radius.md,
        boxShadow: tokens.effect.shadowMd,
        maxHeight: '70vh',
        overflowY: 'auto',
      }}
    >
      {queueOptions.map(renderOption)}
      {foldedOptions.length > 0 && (
        <>
          <div
            style={{
              borderTop: `1px solid ${tokens.color.border.subtle}`,
              margin: '4px 0',
            }}
          />
          {foldedVisible ? (
            foldedOptions.map(renderOption)
          ) : (
            <div
              role="button"
              tabIndex={0}
              style={{ ...rowStyle(false), color: tokens.color.text.secondary }}
              onClick={() => setShowFolded(true)}
              onKeyDown={(event) => {
                if (event.key === 'Enter' || event.key === ' ') {
                  event.preventDefault();
                  setShowFolded(true);
                }
              }}
            >
              {FOLDED_GROUPS_LABEL}
              <span style={{ ...numericStyle, marginLeft: 6, color: tokens.color.text.tertiary }}>{foldedCount}</span>
            </div>
          )}
        </>
      )}
    </div>
  );

  return (
    <Dropdown trigger={['click']} open={open} onOpenChange={setOpen} popupRender={() => panel}>
      <Button aria-label="选择分组" style={{ paddingInline: '8px 10px' }}>
        <span style={{ color: tokens.color.text.tertiary }}>分组</span>
        <span style={{ marginInline: 6, fontWeight: 600 }}>{active?.label ?? '—'}</span>
        <span style={{ ...numericStyle, color: tokens.color.text.secondary, marginRight: 4 }}>({active?.count ?? 0})</span>
        <DownOutlined style={{ fontSize: 10, color: tokens.color.text.tertiary }} />
      </Button>
    </Dropdown>
  );
};

export default GroupMenu;
