import React from 'react';
import { Spin } from 'antd';

const PageLoader: React.FC = () => (
  <div
    style={{
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      minHeight: 240,
      width: '100%',
    }}
  >
    <Spin size="large" tip="加载中..." />
  </div>
);

export default PageLoader;
