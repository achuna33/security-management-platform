/**
 * 抽屉级错误边界——渲染异常只降级为抽屉内的错误提示（可重试），
 * 不再让 React 卸载整棵应用树导致整页白屏。
 */
import React from 'react';
import { Alert, Button, Space } from 'antd';

interface Props {
  children: React.ReactNode;
  /** 边界名称（错误提示用） */
  name?: string;
}

interface State {
  error: Error | null;
  /** 递增触发子树重建（重试） */
  attempt: number;
}

class DrawerErrorBoundary extends React.Component<Props, State> {
  state: State = { error: null, attempt: 0 };

  static getDerivedStateFromError(error: Error): Partial<State> {
    return { error };
  }

  componentDidCatch(error: Error) {
    // 只在控制台留痕，不上抛
    console.warn(`[DrawerErrorBoundary:${this.props.name ?? 'drawer'}]`, error);
  }

  private retry = () => {
    this.setState((s) => ({ error: null, attempt: s.attempt + 1 }));
  };

  render() {
    if (this.state.error) {
      return (
        <Space direction="vertical" style={{ width: '100%' }} size={12}>
          <Alert
            type="error"
            showIcon
            title="该区域渲染出错（不影响页面其他部分）"
            description={
              <div>
                <div style={{ fontSize: 12, color: '#8c8c8c', marginBottom: 8, wordBreak: 'break-all' }}>
                  {String(this.state.error.message ?? this.state.error)}
                </div>
                <Button size="small" onClick={this.retry}>重试渲染</Button>
              </div>
            }
          />
        </Space>
      );
    }
    return <React.Fragment key={this.state.attempt}>{this.props.children}</React.Fragment>;
  }
}

export default DrawerErrorBoundary;
