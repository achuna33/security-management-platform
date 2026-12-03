import React, { useCallback, useLayoutEffect, useRef, useState } from 'react';
import { Alert } from 'antd';
import type { AlertProps } from 'antd';
import { RightOutlined } from '@ant-design/icons';

interface HoverExpandAlertProps {
  type?: AlertProps['type'];
  /** 标题：收起时单行省略展示，展开后完整换行 */
  message: React.ReactNode;
  /** 正文说明：仅在展开后可见 */
  description?: React.ReactNode;
  /** 标题行右侧动作（如「前往」按钮），收起时也保持可点 */
  action?: React.ReactNode;
  /**
   * 常驻展开：正文始终可见，不随鼠标移开而收起。
   * 用于必须被看到的待办列表（如「疑似已修复」待复核）——藏在悬停里的待办等于没有。
   */
  pinned?: boolean;
  style?: React.CSSProperties;
  className?: string;
}

/**
 * 鼠标停留时展开的提示横幅：收起时仅占一行标题（超长省略号截断），
 * 悬停（或键盘聚焦）后平滑展开正文，移开后自动收起。
 * 用于页面内常驻的说明型提示，避免长文案占满版面。
 * 正文放在 message 插槽内自绘（不走 antd description 属性），
 * 以保持收起时与普通单行 Alert 一致的紧凑高度。
 */
const HoverExpandAlert: React.FC<HoverExpandAlertProps> = ({
  type = 'info',
  message,
  description,
  action,
  pinned = false,
  style,
  className,
}) => {
  const [expanded, setExpanded] = useState(false);
  const isOpen = pinned || expanded;
  const bodyRef = useRef<HTMLDivElement>(null);
  const [bodyHeight, setBodyHeight] = useState<number>(0);

  const measure = useCallback(() => {
    const el = bodyRef.current;
    if (el) {
      setBodyHeight(prev => (el.scrollHeight === prev ? prev : el.scrollHeight));
    }
  }, []);

  useLayoutEffect(measure, [measure, message, description, action]);

  // 挂载时若处于隐藏容器（如未激活的 Tab 面板）或字体未就绪，初次测量可能为 0；
  // 用 ResizeObserver 持续跟踪正文实际高度，保证展开时一定能拿到正确值。
  useLayoutEffect(() => {
    const el = bodyRef.current;
    if (!el || typeof ResizeObserver === 'undefined') {
      return;
    }
    const observer = new ResizeObserver(() => measure());
    observer.observe(el);
    return () => observer.disconnect();
  }, [measure, description]);

  const expand = useCallback(() => {
    measure();
    setExpanded(true);
  }, [measure]);

  return (
    <div
      className={className}
      style={style}
      tabIndex={0}
      aria-expanded={isOpen}
      onMouseEnter={pinned ? undefined : expand}
      onMouseLeave={pinned ? undefined : () => setExpanded(false)}
      onFocus={pinned ? undefined : expand}
      onBlur={pinned ? undefined : (e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
          setExpanded(false);
        }
      }}
    >
      <Alert
        type={type}
        showIcon
        message={
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span
                style={{
                  flex: 1,
                  minWidth: 0,
                  whiteSpace: isOpen ? 'normal' : 'nowrap',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                }}
              >
                {message}
              </span>
              {action}
              {pinned ? null : (
                <RightOutlined
                  aria-label={isOpen ? '收起' : '悬停展开'}
                  style={{
                    flexShrink: 0,
                    fontSize: 12,
                    color: 'rgba(0, 0, 0, 0.45)',
                    transform: isOpen ? 'rotate(90deg)' : 'rotate(0deg)',
                    transition: 'transform .2s ease',
                  }}
                />
              )}
            </div>
            {description ? (
              <div
                style={{
                  maxHeight: isOpen ? bodyHeight : 0,
                  marginTop: isOpen ? 8 : 0,
                  opacity: isOpen ? 1 : 0,
                  overflow: 'hidden',
                  transition: 'max-height .25s ease, margin-top .25s ease, opacity .2s ease',
                }}
              >
                <div
                  ref={bodyRef}
                  style={{ fontSize: 13, lineHeight: '22px', opacity: 0.85, whiteSpace: 'normal' }}
                >
                  {description}
                </div>
              </div>
            ) : null}
          </div>
        }
      />
    </div>
  );
};

export default HoverExpandAlert;
