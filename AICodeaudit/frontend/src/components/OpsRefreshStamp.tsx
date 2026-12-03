import React from 'react';
import { Typography } from 'antd';

interface OpsRefreshStampProps {
  /** 最近一次成功取得数据的本地时间；为空表示还没成功过 */
  at?: string | null;
  /** 自动刷新周期（毫秒），用于告诉人数据多久会自己变 */
  intervalMs?: number;
  /** 变色 / 变红 / LIVE 这类阈值或状态的说明 */
  note?: string;
}

/**
 * 运维面板的「更新于」标注（TODO-241 / OPS-14）：此前多数页签看不出数据是什么时候的。
 * at 为空时如实显示「尚未取得数据」，不假装是最新。
 */
const OpsRefreshStamp: React.FC<OpsRefreshStampProps> = ({ at, intervalMs, note }) => (
  <Typography.Text type="secondary" style={{ fontSize: 12 }}>
    {at
      ? <>更新于 {at}（本地时间）{intervalMs ? `，每 ${Math.round(intervalMs / 1000)} 秒自动刷新` : ''}{note ? `。${note}` : ''}</>
      : '尚未取得数据'}
  </Typography.Text>
);

export default OpsRefreshStamp;
