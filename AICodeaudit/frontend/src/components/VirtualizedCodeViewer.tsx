import React, { useEffect, useMemo, useRef, useState } from 'react';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { vscDarkPlus } from 'react-syntax-highlighter/dist/esm/styles/prism';
import { oneLight } from 'react-syntax-highlighter/dist/esm/styles/prism';
import { ghcolors } from 'react-syntax-highlighter/dist/esm/styles/prism';
import type { CodeHighlightTheme } from '../themes';
import {
  highlightChunk,
  HIGHLIGHT_CHUNK_LINES,
  type HighlightLine,
} from '../utils/chunkHighlight';

export type VirtualizedHighlightRole = 'primary' | 'secondary';

export type VirtualizedCodeViewerProps = {
  content: string;
  height?: number;
  fontSize?: number;
  lineHeight?: number;
  overscan?: number;
  highlightTargets?: Array<{ line: number; role: VirtualizedHighlightRole }>;
  scrollToLine?: number;
  /**
   * 超大文件窗口半径（按绝对行号，前后各取 N 行）。
   * 传入正数且总行数超过 ultraLineThreshold 时启用窗口模式。
   */
  windowRadius?: number;
  /** 超过该行数时启用窗口模式，默认 5000 */
  ultraLineThreshold?: number;
  /** 窗口模式变化时回调，便于外层展示提示文案 */
  onWindowModeChange?: (info: {
    enabled: boolean;
    totalLines: number;
    startLine: number;
    endLine: number;
  }) => void;
  /** 语法着色语言（refractor 注册名，如 java/go/php）；缺省 java。仅对可视区所在块着色 */
  language?: string;
};

const DEFAULT_HEIGHT = 500;
const DEFAULT_FONT_SIZE = 12;
const DEFAULT_LINE_HEIGHT = 22;
const DEFAULT_OVERSCAN = 24;
const DEFAULT_WINDOW_RADIUS = 200;
const DEFAULT_ULTRA_LINE_THRESHOLD = 5000;
/** 滚动更新节流：约 30fps，避免每一帧都触发 React 重渲染 */
const SCROLL_THROTTLE_MS = 32;

const EMPTY_HIGHLIGHT_TARGETS: Array<{ line: number; role: VirtualizedHighlightRole }> = [];

// 与 CodeBlockHighlighter 同一套主题，保证虚拟视图与小文件 CodeBlock 的着色观感一致
const HIGHLIGHT_STYLES: Record<CodeHighlightTheme, typeof vscDarkPlus> = {
  vscDarkPlus,
  oneLight,
  ghcolors,
};

const MONOSPACE_FONT_FAMILY =
  'SFMono-Regular, Consolas, "Liberation Mono", Menlo, Courier, monospace';

const VirtualizedCodeViewer: React.FC<VirtualizedCodeViewerProps> = ({
  content,
  height = DEFAULT_HEIGHT,
  fontSize = DEFAULT_FONT_SIZE,
  lineHeight = DEFAULT_LINE_HEIGHT,
  overscan = DEFAULT_OVERSCAN,
  highlightTargets = EMPTY_HIGHLIGHT_TARGETS,
  scrollToLine = 0,
  windowRadius = DEFAULT_WINDOW_RADIUS,
  ultraLineThreshold = DEFAULT_ULTRA_LINE_THRESHOLD,
  onWindowModeChange,
  language = 'java',
}) => {
  const tokens = useThemeTokens();
  const containerRef = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const rafRef = useRef<number | null>(null);
  const lastScrollCommitRef = useRef(0);
  const pendingScrollTopRef = useRef(0);

  const allLines = useMemo(() => content.split('\n'), [content]);

  const windowInfo = useMemo(() => {
    const totalLines = allLines.length;
    const center = scrollToLine > 0 ? scrollToLine : 1;
    const shouldWindow =
      windowRadius > 0 && totalLines > ultraLineThreshold;
    if (!shouldWindow) {
      return {
        enabled: false,
        totalLines,
        startLine: 1,
        endLine: totalLines,
        lines: allLines,
        lineOffset: 0,
      };
    }
    const startIndex = Math.max(0, center - 1 - windowRadius);
    const endIndex = Math.min(totalLines, center + windowRadius);
    return {
      enabled: true,
      totalLines,
      startLine: startIndex + 1,
      endLine: endIndex,
      lines: allLines.slice(startIndex, endIndex),
      lineOffset: startIndex,
    };
  }, [allLines, scrollToLine, ultraLineThreshold, windowRadius]);

  useEffect(() => {
    onWindowModeChange?.({
      enabled: windowInfo.enabled,
      totalLines: windowInfo.totalLines,
      startLine: windowInfo.startLine,
      endLine: windowInfo.endLine,
    });
  }, [onWindowModeChange, windowInfo.enabled, windowInfo.endLine, windowInfo.startLine, windowInfo.totalLines]);

  const highlightMap = useMemo(() => {
    const map = new Map<number, VirtualizedHighlightRole>();
    highlightTargets.forEach((target) => {
      if (target.line > 0) {
        map.set(target.line, target.role);
      }
    });
    return map;
  }, [highlightTargets]);

  // 可视区语法着色：token 类型 → 主题样式对象（与 CodeBlock 同主题）
  const themeName: CodeHighlightTheme = tokens.code.theme;
  const styleRecord = HIGHLIGHT_STYLES[themeName] ?? vscDarkPlus;
  const spanStyleFor = useMemo(() => {
    const record = styleRecord as unknown as Record<string, React.CSSProperties>;
    const cache = new Map<string, React.CSSProperties | undefined>();
    return (types: string[]): React.CSSProperties | undefined => {
      const key = types.join('.');
      if (cache.has(key)) return cache.get(key);
      let style: React.CSSProperties = {};
      for (const tokenType of types) {
        // react-syntax-highlighter v16 主题键为裸类型名（keyword/comment/...），兼容带 token. 前缀的变体
        const s = record[tokenType] ?? record[`token.${tokenType}`];
        if (s) style = { ...style, ...s };
      }
      const resolved = Object.keys(style).length > 0 ? style : undefined;
      cache.set(key, resolved);
      return resolved;
    };
  }, [themeName]); // styleRecord 随 themeName 确定
  const baseCodeColor = useMemo(() => {
    const base = (styleRecord as unknown as Record<string, React.CSSProperties>)['code[class*="language-"]'];
    return base?.color as string | undefined;
  }, [themeName]);

  const lines = windowInfo.lines;
  const totalHeight = lines.length * lineHeight;
  const gutterWidth = useMemo(
    () => Math.max(52, String(windowInfo.totalLines).length * 10 + 20),
    [windowInfo.totalLines]
  );

  const visibleCount = Math.max(1, Math.ceil(height / lineHeight));
  const startIndex = Math.max(0, Math.floor(scrollTop / lineHeight) - overscan);
  const endIndex = Math.min(lines.length, startIndex + visibleCount + overscan * 2);

  // 可视区所在块的惰性语法着色：100 行对齐块（refractor 懒加载）；可视窗口跨块时
  // 取覆盖窗口的连续块切片（1~2 块），滚动跨块时重取，避免整文件 tokenize 卡顿
  const [highlightedChunk, setHighlightedChunk] = useState<{
    key: string;
    blockStart: number;
    lines: HighlightLine[];
  } | null>(null);
  const requestedHighlightKeyRef = useRef<string | null>(null);
  const highlightBlockStart = Math.max(
    0,
    Math.floor(startIndex / HIGHLIGHT_CHUNK_LINES) * HIGHLIGHT_CHUNK_LINES
  );
  const highlightBlockEnd = Math.min(
    lines.length,
    Math.max(
      highlightBlockStart + HIGHLIGHT_CHUNK_LINES,
      Math.ceil((endIndex + 1) / HIGHLIGHT_CHUNK_LINES) * HIGHLIGHT_CHUNK_LINES
    )
  );
  const highlightKey = `${themeName}:${language}:${windowInfo.lineOffset}:${highlightBlockStart}:${highlightBlockEnd}:${content.length}`;
  useEffect(() => {
    if (!language) return;
    const chunkCode = lines.slice(highlightBlockStart, highlightBlockEnd).join('\n');
    if (!chunkCode) return;
    if (requestedHighlightKeyRef.current === highlightKey && highlightedChunk?.key === highlightKey) {
      return;
    }
    requestedHighlightKeyRef.current = highlightKey;
    let cancelled = false;
    void highlightChunk(chunkCode, language, { cancelled }).then((hl) => {
      if (!cancelled) {
        setHighlightedChunk({ key: highlightKey, blockStart: highlightBlockStart, lines: hl });
      }
    });
    return () => {
      cancelled = true;
    };
  }, [content, language, highlightBlockStart, highlightBlockEnd, highlightKey, windowInfo.lineOffset, lines, highlightedChunk?.key]);

  const visibleRows = useMemo(() => {
    const rows: Array<{ absoluteLine: number; content: string }> = [];
    for (let i = startIndex; i < endIndex; i += 1) {
      rows.push({
        absoluteLine: windowInfo.lineOffset + i + 1,
        content: lines[i] ?? '',
      });
    }
    return rows;
  }, [endIndex, lines, startIndex, windowInfo.lineOffset]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container || scrollToLine <= 0) return;
    const localLine = scrollToLine - windowInfo.lineOffset;
    if (localLine < 1 || localLine > lines.length) return;
    const targetTop = Math.max(0, (localLine - 1) * lineHeight - height / 2 + lineHeight / 2);
    container.scrollTop = targetTop;
    setScrollTop(targetTop);
  }, [content, height, lineHeight, lines.length, scrollToLine, windowInfo.lineOffset]);

  useEffect(() => {
    return () => {
      if (rafRef.current != null) {
        cancelAnimationFrame(rafRef.current);
      }
    };
  }, []);

  const handleScroll = (event: React.UIEvent<HTMLDivElement>) => {
    pendingScrollTopRef.current = event.currentTarget.scrollTop;
    const now = performance.now();
    const elapsed = now - lastScrollCommitRef.current;
    if (elapsed >= SCROLL_THROTTLE_MS) {
      lastScrollCommitRef.current = now;
      setScrollTop(pendingScrollTopRef.current);
      return;
    }
    if (rafRef.current != null) return;
    rafRef.current = requestAnimationFrame(() => {
      rafRef.current = null;
      lastScrollCommitRef.current = performance.now();
      setScrollTop(pendingScrollTopRef.current);
    });
  };

  // 当前着色块覆盖的本地行区间（窗口模式下行号有 lineOffset，块区间按窗口内本地行计算）
  const highlightedRange = useMemo(() => {
    if (!highlightedChunk) return null;
    return { start: highlightedChunk.blockStart, end: highlightedChunk.blockStart + highlightedChunk.lines.length };
  }, [highlightedChunk]);

  return (
    <div
      ref={containerRef}
      onScroll={handleScroll}
      style={{
        height,
        maxHeight: height,
        overflow: 'auto',
        background: tokens.code.bg,
        borderRadius: 6,
        fontSize,
        fontFamily: MONOSPACE_FONT_FAMILY,
      }}
    >
      <div
        style={{
          position: 'relative',
          height: totalHeight,
          minWidth: '100%',
        }}
      >
        {visibleRows.map((row) => {
          const role = highlightMap.get(row.absoluteLine);
          const highlight = role ? tokens.code.lineHighlight[role] : null;
          const localIndex = row.absoluteLine - windowInfo.lineOffset - 1;
          const spanList =
            highlightedRange &&
            localIndex >= highlightedRange.start &&
            localIndex < highlightedRange.end
              ? highlightedChunk!.lines[localIndex - highlightedRange.start]
              : null;
          return (
            <div
              key={row.absoluteLine}
              data-line-highlight={role}
              style={{
                position: 'absolute',
                top: localIndex * lineHeight,
                left: 0,
                right: 0,
                height: lineHeight,
                display: 'flex',
                alignItems: 'center',
                background: highlight?.bg ?? 'transparent',
                borderLeft: `3px solid ${highlight?.border ?? 'transparent'}`,
                boxSizing: 'border-box',
              }}
            >
              <span
                style={{
                  width: gutterWidth,
                  flexShrink: 0,
                  textAlign: 'right',
                  padding: '0 12px 0 10px',
                  color: tokens.color.text.tertiary,
                  userSelect: 'none',
                  borderRight: `1px solid ${tokens.color.border.default}`,
                  boxSizing: 'border-box',
                  lineHeight: `${lineHeight}px`,
                }}
              >
                {row.absoluteLine}
              </span>
              <span
                data-line-number={row.absoluteLine}
                style={{
                  display: 'block',
                  padding: '0 12px',
                  color: spanList && spanList.length
                    ? (baseCodeColor ?? tokens.color.text.primary)
                    : tokens.color.text.primary,
                  whiteSpace: 'pre',
                  minWidth: 'max-content',
                  lineHeight: `${lineHeight}px`,
                }}
              >
                {spanList && spanList.length
                  ? spanList.map((span, spanIdx) => {
                      const spanStyle = spanStyleFor(span.types);
                      if (!spanStyle) {
                        return <React.Fragment key={spanIdx}>{span.text}</React.Fragment>;
                      }
                      return (
                        <span key={spanIdx} style={spanStyle}>
                          {span.text}
                        </span>
                      );
                    })
                  : row.content.length > 0
                    ? row.content
                    : ' '}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
};

export default VirtualizedCodeViewer;
