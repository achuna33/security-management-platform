import React, { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Dropdown, Typography } from 'antd';
import { RobotOutlined } from '@ant-design/icons';
import type { MenuProps } from 'antd';
import {
  VULNERABILITY_STATUS_OPTIONS,
  vulnerabilityStatusLabel,
} from '../utils/vulnerabilityStatus';
import type { ThemeTokens } from '../themes/types';
import type { DefectLineNote } from '../utils/methodLocation';

const { Text } = Typography;

const AI_AUDIT_MENU_KEY = '__ai_audit__';
const EXPANDED_PATHS_HEADER_HEIGHT = 34;
const EXPANDED_PATH_ITEM_HEIGHT = 48;
/** 截断提示行「仅列出前 N 条（共 M 条链路行）」 */
const EXPANDED_PATHS_MORE_HEIGHT = 18;

export type DefectSidebarItem = {
  id: number;
  file: string;
  methodName: string;
  line: number;
  status: string;
  shortClassName: string;
  displayTitle: string;
  displaySubtitle: string;
  /** 同漏洞编号下的链路行数（列表折叠后只留代表行）；无分组或只有一行时为 null */
  chainCount?: number | null;
};

export type DefectSidebarPath = {
  key: string;
  label: string;
  subtitle: string;
};

/** 路径清单的截断事实：只认接口的 truncated 标志；total 为同漏洞编号下的链路行数（未知为 null）。 */
export type DefectSidebarPathCoverage = { truncated: boolean; total: number | null };

type DefectSidebarVirtualListProps = {
  items: DefectSidebarItem[];
  selectedId?: number | null;
  /** 选中条目的展示行号覆盖：反编译内容上字节码行号与文本错位，用文本锚定行替代 */
  selectedLineOverride?: number | null;
  /** 选中条目的行号口径说明（反编译文本行 / 扫描记录行号），进悬停提示 */
  selectedLineNote?: DefectLineNote | null;
  expandedItemId?: number | null;
  expandedPaths?: DefectSidebarPath[];
  /** 展开行的路径清单是否被截断（同级链超过上限）；截断时列表下方提示「仅列出前 N 条」 */
  expandedPathCoverage?: DefectSidebarPathCoverage | null;
  selectedPathKey?: string | null;
  tokens: ThemeTokens;
  canUpdateStatus: boolean;
  maxHeight?: number;
  itemHeight?: number;
  onSelect: (id: number) => void;
  onPathSelect?: (id: number, pathKey: string) => void;
  onStatusChange: (id: number, status: string) => void;
  onAiAudit?: (id: number) => void;
  /** 路径子行右键「AI 审计（仅此路径）」：只审计右键的那条调用链路径；displayIndex 为侧栏展示序号（从 1 起） */
  onPathAiAudit?: (id: number, pathKey: string, displayIndex: number) => void;
  statusDotColor: (status: string | undefined) => string;
};

const AI_AUDIT_PATH_MENU_KEY = '__ai_audit_path__';

const DefectSidebarRow = memo(function DefectSidebarRow({
  item,
  selected,
  lineOverride,
  lineNote,
  tokens,
  canUpdateStatus,
  statusDotColor,
  onSelect,
  expandedPaths,
  pathCoverage,
  selectedPathKey,
  onPathSelect,
  onStatusChange,
  onAiAudit,
  onPathAiAudit,
}: {
  item: DefectSidebarItem;
  selected: boolean;
  /** 反编译文本锚定行（仅选中行传入）：优先于记录携带的字节码行号 */
  lineOverride?: number;
  /** 行号口径说明（仅选中行传入）：说明展示的行号来自反编译文本还是扫描记录 */
  lineNote?: DefectLineNote | null;
  tokens: ThemeTokens;
  canUpdateStatus: boolean;
  statusDotColor: (status: string | undefined) => string;
  onSelect: (id: number) => void;
  expandedPaths?: DefectSidebarPath[];
  /** 路径清单的截断事实（仅展开行传入） */
  pathCoverage?: DefectSidebarPathCoverage | null;
  selectedPathKey?: string | null;
  onPathSelect?: (id: number, pathKey: string) => void;
  onStatusChange: (id: number, status: string) => void;
  onAiAudit?: (id: number) => void;
  onPathAiAudit?: (id: number, pathKey: string, displayIndex: number) => void;
}) {
  const shownLine =
    typeof lineOverride === 'number' && lineOverride > 0 ? lineOverride : item.line;
  const lineLabel = shownLine > 0 ? `L${shownLine}` : '';
  const titleText = `${item.displayTitle}${lineLabel ? `  ${lineLabel}` : ''}`;
  const tooltipText = [
    vulnerabilityStatusLabel(item.status),
    titleText,
    item.displaySubtitle,
    item.chainCount != null
      ? `同一漏洞编号在本任务里有 ${item.chainCount} 条链路行（每链一行，列表已折叠为一条）；展开后按节点序列去重列出调用图路径，最多 21 条`
      : null,
    lineNote?.note,
  ]
    .filter(Boolean)
    .join(' | ');

  const headerRow = (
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
        <span
          className="defect-sidebar-row__line"
          style={{
            color: tokens.color.text.tertiary,
            borderBottom: lineNote ? '1px dashed' : undefined,
          }}
        >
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
      label: 'AI 审计（全部路径）',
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

  // 漏洞级菜单只挂在标题行上；路径子行有独立右键菜单，避免右键路径时误触发全路径审计
  const headerWithMenu = menuItems.length > 0 ? (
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
      {headerRow}
    </Dropdown>
  ) : headerRow;

  return (
    <div>
      {headerWithMenu}
      {selected && expandedPaths && expandedPaths.length > 0 && (
        <div className="defect-sidebar-paths">
          <div
            className="defect-sidebar-paths__heading"
            title={
              pathCoverage?.truncated
                ? `还有未列出的同级链：仅列出前 ${expandedPaths.length} 条${
                    pathCoverage.total != null ? `（同漏洞编号共 ${pathCoverage.total} 条链路行）` : ''
                  }；同一漏洞编号下的链路行按节点序列去重后列出（主链在前），一次最多列出 21 条`
                : '同一漏洞编号下的链路行按节点序列去重后列出（主链在前）；一次最多列出 21 条'
            }
          >
            {/* 截断时序号带「+」：提示行在清单末尾，清单长时要滚动才看得到 */}
            调用图路径 ({expandedPaths.length}
            {pathCoverage?.truncated ? '+' : ''})
          </div>
          {expandedPaths.map((path, index) => {
            const pathButton = (
              <button
                type="button"
                className={`defect-sidebar-path${selectedPathKey === path.key ? ' is-selected' : ''}`}
                title={`${path.label} | ${path.subtitle}`}
                onClick={(event) => {
                  event.stopPropagation();
                  onPathSelect?.(item.id, path.key);
                }}
              >
                <span className="defect-sidebar-path__index">{index + 1}</span>
                <span className="defect-sidebar-path__content">
                  <span className="defect-sidebar-path__label">{path.label}</span>
                  <span className="defect-sidebar-path__subtitle">{path.subtitle}</span>
                </span>
              </button>
            );
            if (!onPathAiAudit) {
              return (
                <div key={path.key} style={{ display: 'flex' }}>
                  {pathButton}
                </div>
              );
            }
            return (
              <Dropdown
                key={path.key}
                trigger={['contextMenu']}
                menu={{
                  items: [
                    {
                      key: AI_AUDIT_PATH_MENU_KEY,
                      icon: <RobotOutlined />,
                      label: 'AI 审计（仅此路径）',
                    },
                  ],
                  onClick: ({ key }) => {
                    if (key === AI_AUDIT_PATH_MENU_KEY) {
                      onPathSelect?.(item.id, path.key);
                      onPathAiAudit(item.id, path.key, index + 1);
                    }
                  },
                }}
              >
                <div style={{ display: 'flex' }}>{pathButton}</div>
              </Dropdown>
            );
          })}
          {pathCoverage?.truncated && (
            <div className="defect-sidebar-paths__more">
              仅列出前 {expandedPaths.length} 条
              {pathCoverage.total != null ? `（同漏洞编号共 ${pathCoverage.total} 条链路行）` : '（还有未列出的链路行）'}
            </div>
          )}
        </div>
      )}
    </div>
  );
});

const DefectSidebarVirtualList: React.FC<DefectSidebarVirtualListProps> = ({
  items,
  selectedId,
  selectedLineOverride,
  selectedLineNote,
  expandedItemId,
  expandedPaths,
  expandedPathCoverage = null,
  selectedPathKey,
  tokens,
  canUpdateStatus,
  maxHeight = 360,
  itemHeight = 48,
  onSelect,
  onPathSelect,
  onStatusChange,
  onAiAudit,
  onPathAiAudit,
  statusDotColor,
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const overscan = 6;
  // 展开行里路径清单占的高度：标题 + 每条路径 + （截断时的）提示行
  const expandedPathsHeight = expandedPaths && expandedPaths.length > 0
    ? EXPANDED_PATHS_HEADER_HEIGHT
      + expandedPaths.length * EXPANDED_PATH_ITEM_HEIGHT
      + (expandedPathCoverage?.truncated ? EXPANDED_PATHS_MORE_HEIGHT : 0)
    : 0;

  const onScroll = useCallback((e: React.UIEvent<HTMLDivElement>) => {
    setScrollTop(e.currentTarget.scrollTop);
  }, []);

  useEffect(() => {
    if (selectedId == null || !containerRef.current) return;
    const index = items.findIndex((item) => item.id === selectedId);
    if (index < 0) return;
    const expandedHeight = expandedItemId != null ? expandedPathsHeight : 0;
    const top = items.slice(0, index).reduce(
      (offset, item) => offset + itemHeight + (item.id === expandedItemId ? expandedHeight : 0),
      0
    );
    const bottom = top + itemHeight;
    const viewTop = containerRef.current.scrollTop;
    const viewBottom = viewTop + containerRef.current.clientHeight;
    if (top < viewTop) {
      containerRef.current.scrollTop = top;
    } else if (bottom > viewBottom) {
      containerRef.current.scrollTop = bottom - containerRef.current.clientHeight;
    }
  }, [expandedItemId, expandedPathsHeight, selectedId, items, itemHeight]);

  const { visibleRows, totalHeight } = useMemo(() => {
    const expandedHeight = expandedItemId != null ? expandedPathsHeight : 0;
    const rowHeights = items.map((item) =>
      item.id === expandedItemId ? itemHeight + expandedHeight : itemHeight
    );
    const offsets: number[] = [];
    let total = 0;
    rowHeights.forEach((height) => {
      offsets.push(total);
      total += height;
    });

    let startIndex = 0;
    while (
      startIndex < items.length
      && offsets[startIndex] + rowHeights[startIndex] < scrollTop
    ) {
      startIndex += 1;
    }
    startIndex = Math.max(0, startIndex - overscan);

    let endIndex = startIndex;
    const viewportEnd = scrollTop + maxHeight;
    while (
      endIndex < items.length
      && (offsets[endIndex] < viewportEnd || endIndex < startIndex + overscan * 2)
    ) {
      endIndex += 1;
    }

    return {
      totalHeight: total,
      visibleRows: items.slice(startIndex, endIndex).map((item, relativeIndex) => {
        const index = startIndex + relativeIndex;
        return {
          item,
          top: offsets[index],
          height: rowHeights[index],
        };
      }),
    };
  }, [
    expandedItemId,
    expandedPathsHeight,
    itemHeight,
    items,
    maxHeight,
    overscan,
    scrollTop,
  ]);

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
        ['--defect-row-path-heading' as string]: tokens.color.text.tertiary,
        ['--defect-row-path-hover-bg' as string]: tokens.color.interactive.hoverBg,
        ['--defect-row-path-index-bg' as string]: tokens.color.bg.muted,
        ['--defect-row-path-index-fg' as string]: tokens.color.primary,
        ['--defect-row-path-label' as string]: tokens.color.text.secondary,
        ['--defect-row-path-subtitle' as string]: tokens.color.text.tertiary,
      }}
      onScroll={onScroll}
    >
      <div style={{ height: totalHeight, position: 'relative' }}>
        {visibleRows.map(({ item, top, height }) => (
            <div
              key={item.id}
              style={{
                position: 'absolute',
                top,
                left: 0,
                right: 0,
                height,
              }}
            >
              <DefectSidebarRow
                item={item}
                selected={selectedId === item.id}
                lineOverride={selectedId === item.id ? selectedLineOverride : undefined}
                lineNote={selectedId === item.id ? selectedLineNote ?? null : undefined}
                tokens={tokens}
                canUpdateStatus={canUpdateStatus}
                statusDotColor={statusDotColor}
                onSelect={onSelect}
                expandedPaths={item.id === expandedItemId ? expandedPaths : undefined}
                pathCoverage={item.id === expandedItemId ? expandedPathCoverage : undefined}
                selectedPathKey={selectedPathKey}
                onPathSelect={onPathSelect}
                onStatusChange={onStatusChange}
                onAiAudit={onAiAudit}
                onPathAiAudit={onPathAiAudit}
              />
            </div>
          ))}
      </div>
    </div>
  );
};

export default memo(DefectSidebarVirtualList);
