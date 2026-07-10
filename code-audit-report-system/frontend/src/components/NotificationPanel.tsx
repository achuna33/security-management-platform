import React, { useCallback, useEffect, useState } from 'react';
import { Badge, Button, Drawer, Empty, List, Space, Typography, message } from 'antd';
import { BellOutlined } from '@ant-design/icons';
import dayjs from 'dayjs';
import { useNavigate } from 'react-router-dom';
import { notificationApi } from '../services/api';

interface NotificationItem {
  id: number;
  type: string;
  title: string;
  content?: string;
  relatedType?: string;
  relatedId?: number;
  read?: boolean;
  createdAt?: string;
}

const NotificationPanel: React.FC = () => {
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [unreadCount, setUnreadCount] = useState(0);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);

  const fetchUnreadCount = useCallback(async () => {
    try {
      const data = await notificationApi.getUnreadCount();
      setUnreadCount(data?.count ?? 0);
    } catch {
      setUnreadCount(0);
    }
  }, []);

  const fetchNotifications = useCallback(async () => {
    setLoading(true);
    try {
      const data = await notificationApi.getNotifications({ page: 0, size: 30 });
      setNotifications(data?.content ?? data ?? []);
    } catch {
      message.error('加载通知失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchUnreadCount();
    const timer = setInterval(fetchUnreadCount, 60000);
    return () => clearInterval(timer);
  }, [fetchUnreadCount]);

  const handleOpen = () => {
    setOpen(true);
    fetchNotifications();
  };

  const handleClick = async (item: NotificationItem) => {
    if (!item.read) {
      await notificationApi.markAsRead(item.id);
      fetchUnreadCount();
    }
    if (item.relatedType === 'vulnerability' && item.relatedId) {
      navigate(`/vulnerabilities/${item.relatedId}`);
      setOpen(false);
    } else if (item.relatedType === 'approval') {
      navigate('/vulnerability-approvals');
      setOpen(false);
    }
  };

  const handleMarkAllRead = async () => {
    await notificationApi.markAllAsRead();
    message.success('已全部标为已读');
    fetchUnreadCount();
    fetchNotifications();
  };

  return (
    <>
      <Badge count={unreadCount} size="small">
        <Button
          type="text"
          icon={<BellOutlined />}
          onClick={handleOpen}
          style={{
            fontSize: '20px',
            color: '#667085',
            padding: '8px',
            borderRadius: 10,
            background: 'rgba(103, 122, 142, 0.08)',
          }}
        />
      </Badge>

      <Drawer
        title="通知中心"
        placement="right"
        width={420}
        open={open}
        onClose={() => setOpen(false)}
        extra={
          unreadCount > 0 ? (
            <Button type="link" onClick={handleMarkAllRead}>全部已读</Button>
          ) : null
        }
      >
        {notifications.length === 0 && !loading ? (
          <Empty description="暂无通知" />
        ) : (
          <List
            loading={loading}
            dataSource={notifications}
            renderItem={(item) => (
              <List.Item
                style={{
                  cursor: 'pointer',
                  background: item.read ? 'transparent' : '#f0f7ff',
                  borderRadius: 8,
                  marginBottom: 8,
                  padding: '12px 8px',
                }}
                onClick={() => handleClick(item)}
              >
                <List.Item.Meta
                  title={
                    <Space>
                      {!item.read && <Badge status="processing" />}
                      <Typography.Text strong={!item.read}>{item.title}</Typography.Text>
                    </Space>
                  }
                  description={
                    <div>
                      {item.content && (
                        <div style={{ marginBottom: 4, color: '#666' }}>{item.content}</div>
                      )}
                      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                        {item.createdAt ? dayjs(item.createdAt).format('YYYY-MM-DD HH:mm') : ''}
                      </Typography.Text>
                    </div>
                  }
                />
              </List.Item>
            )}
          />
        )}
      </Drawer>
    </>
  );
};

export default NotificationPanel;
