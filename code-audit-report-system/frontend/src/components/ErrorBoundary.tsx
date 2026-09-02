// @ts-nocheck
import React, { Component, ErrorInfo, ReactNode } from 'react';
import { Result, Button } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  error?: Error;
}

class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = {
      hasError: false,
    };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    // 更新状态，下次渲染时显示备用UI
    return {
      hasError: true,
      error,
    };
  }

  componentDidCatch(error: Error, errorInfo: ErrorInfo): void {
    // 可以在这里记录错误信息
    console.error('ErrorBoundary caught an error:', error, errorInfo);
  }

  handleReload = (): void => {
    // 重置状态并尝试重新加载组件
    this.setState({
      hasError: false,
      error: undefined,
    });
  };

  render(): ReactNode {
    if (this.state.hasError) {
      // 显示备用UI
      return (
        <div style={{ padding: '24px' }}>
          <Result
            status="500"
            title="发生了一些错误"
            subTitle={this.state.error?.message || '组件渲染时出现了错误，请尝试重新加载。'}
            extra={
              <Button type="primary" icon={<ReloadOutlined />} onClick={this.handleReload}>
                重新加载
              </Button>
            }
          />
        </div>
      );
    }

    // 如果没有错误，正常渲染子组件
    return this.props.children;
  }
}

export default ErrorBoundary;