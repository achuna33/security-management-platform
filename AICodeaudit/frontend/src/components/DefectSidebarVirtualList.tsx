import React, { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Dropdown, Typography } from 'antd';
import { RobotOutlined } from '@ant-design/icons';
import type { MenuProps } from 'antd';
import {
  VULNERABILITY_STATUS_OPTIONS,
  vulnerabilityStatusLabel,
} from '../utils/vulnerabilityStatus';
import type { ThemeTokens } from '../themes/types';

const { Text } = Typography;

const AI_AUDIT_MENU_KEY = '__ai_audit__';

export type DefectSidebarItem = {
  id: number;
  file: string;
  methodName: string;
  line: number;
  status: string;
  shortClassName: string;
  displayTitle: string;
  displaySubtitle: string;
};

type DefectSidebarVirtualListProps = {
  items: DefectSidebarItem[];
  selectedId?: number | null;
  tokens: ThemeTokens;
  canUpdateStatus: boolean;
  maxHeight?: number;
  itemHeight?: number;
  onSelect: (id: number) => void;
  onStatusChange: (id: number, status: string) => void;
  onAiAudit?: (id: number) => void;
  statusDotColor: (status: string | undefined) => string;
};

const DefectSidebarRow = memo(function DefectSidebarRow({
  item,
  selected,
  tokens,
  canUpdateStatus,
  statusDotColor,
  onSelect,
  onStatusChange,
  onAiAudit,
}: {
  item: DefectSidebarItem;
  selected: boolean;
  tokens: ThemeTokens;
  canUpdateStatus: boolean;
  statusDotColor: (status: string | undefined) => string;
  onSelect: (id: number) => void;
  onStatusChange: (id: number, status: string) => void;
  onAiAudit?: (id: number) => void;
}) {
  const lineLabel = item.line > 0 ? `L${item.line}` : '';
  const titleText = `${item.displayTitle}${lineLabel ? `  ${lineLabel}` : ''}`;
  const tooltipText = [vulnerabilityStatusLabel(item.status), titleText, item.displaySubtitle]
    .filter(Boolean)
    .join(' | ');

  const row = (
    <div
      className={`defect-sidebar-row${selected ? ' is-selected' : ''}`}
      title={tooltipText}
      onClick={(e) => {
        e.stopPropagation();
        onSelect(item.id);
      }}
    >
      <span
        className="defect-sidebar-row__dot"
        style={{ background: statusDotColor(item.status) }}
      />
      <div className="defect-sidebar-row__content">
        <Text ellipsis className="defect-sidebar-row__label" style={{ color: tokens.color.text.secondary }}>
          {item.displayTitle}
        </Text>
        <Text ellipsis className="defect-sidebar-row__subtitle" style={{ color: tokens.color.text.tertiary }}>
          {item.displaySubtitle}
        </Text>
      </div>
      {lineLabel && (
        <span className="defect-sidebar-row__line" style={{ color: tokens.color.text.tertiary }}>
          {lineLabel}
        </span>
      )}
    </div>
  );

  const menuItems: MenuProps['items'] = [];
  if (onAiAudit) {
    menuItems.push({
      key: AI_AUDIT_MENU_KEY,
      icon: <RobotOutlined />,
      label: 'AI 审计',
    });
  }
  if (canUpdateStatus) {
    if (menuItems.length > 0) {
      menuItems.push({ type: 'divider' });
    }
    menuItems.push(
      ...VULNERABILITY_STATUS_OPTIONS.map((option) => ({
        key: option.key,
        label: option.label,
        disabled: item.status === option.key,
      }))
    );
  }

  if (menuItems.length === 0) {
    return row;
  }

  return (
    <Dropdown
      trigger={['contextMenu']}
      menu={{
        items: menuItems,
        onClick: ({ key }) => {
          if (key === AI_AUDIT_MENU_KEY) {
            onSelect(item.id);
            onAiAudit?.(item.id);
            return;
          }
          onStatusChange(item.id, key);
        },
      }}
    >
      {row}
    </Dropdown>
  );
});

const DefectSidebarVirtualList: React.FC<DefectSidebarVirtualListProps> = ({
  items,
  selectedId,
  tokens,
  canUpdateStatus,
  maxHeight = 360,
  itemHeight = 48,
  onSelect,
  onStatusChange,
  onAiAudit,
  statusDotColor,
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const overscan = 6;

  const onScroll = useCallback((e: React.UIEvent<HTMLDivElement>) => {
    setScrollTop(e.currentTarget.scrollTop);
  }, []);

  useEffect(() => {
    if (selectedId == null || !containerRef.current) return;
    const index = items.findIndex((item) => item.id === selectedId);
    if (index < 0) return;
    const top = index * itemHeight;
    const bottom = top + itemHeight;
    const viewTop = containerRef.current.scrollTop;
    const viewBottom = viewTop + containerRef.current.clientHeight;
    if (top < viewTop) {
      containerRef.current.scrollTop = top;
    } else if (bottom > viewBottom) {
      containerRef.current.scrollTop = bottom - containerRef.current.clientHeight;
    }
  }, [selectedId, items, itemHeight]);

  const { start, end, offsetY, totalHeight } = useMemo(() => {
    const total = items.length * itemHeight;
    const startIndex = Math.max(0, Math.floor(scrollTop / itemHeight) - overscan);
    const visibleCount = Math.ceil(maxHeight / itemHeight) + overscan * 2;
    const endIndex = Math.min(items.length, startIndex + visibleCount);
    return {
      start: startIndex,
      end: endIndex,
      offsetY: startIndex * itemHeight,
      totalHeight: total,
    };
  }, [items.length, itemHeight, maxHeight, scrollTop, overscan]);

  const visibleItems = items.slice(start, end);

  if (items.length === 0) {
    return (
      <Text type="secondary" style={{ fontSize: 12, padding: '8px 10px', display: 'block' }}>
        暂无漏洞信息
      </Text>
    );
  }

  return (
    <div
      ref={containerRef}
      className="defect-sidebar-virtual-list"
      style={{
        maxHeight,
        overflow: 'auto',
        position: 'relative',
        ['--defect-row-selected-bg' as string]: tokens.color.interactive.selectedBg,
        ['--defect-row-selected-border' as string]: tokens.color.interactive.selectedBorder,
        ['--defect-row-hover-bg' as string]: tokens.color.interactive.hoverBg,
      }}
      onScroll={onScroll}
    >
      <div style={{ height: totalHeight, position: 'relative' }}>
        <div style={{ transform: `translateY(${offsetY}px)` }}>
          {visibleItems.map((item) => (
            <div key={item.id} style={{ height: itemHeight }}>
              <DefectSidebarRow
                item={item}
                selected={selectedId === item.id}
                tokens={tokens}
                canUpdateStatus={canUpdateStatus}
                statusDotColor={statusDotColor}
                onSelect={onSelect}
                onStatusChange={onStatusChange}
                onAiAudit={onAiAudit}
              />
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

export default memo(DefectSidebarVirtualList);
