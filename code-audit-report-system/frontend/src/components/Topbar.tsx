import React, { useState, useEffect } from 'react';
import { Layout, Button, Typography, Avatar, Dropdown, Space } from 'antd';
import { MenuOutlined, LogoutOutlined, SettingOutlined, InfoOutlined, SafetyCertificateFilled } from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import { message } from 'antd';
import { authApi } from '../services/api';
import NotificationPanel from './NotificationPanel';

const { Header } = Layout;
const { Text } = Typography;

interface TopbarProps {
  onMenuClick: () => void;
}

const Topbar: React.FC<TopbarProps> = ({ onMenuClick }) => {
  const navigate = useNavigate();
  const [userName, setUserName] = useState('管理员');
  const [userRole, setUserRole] = useState('管理员');

  // 获取当前用户信息
  useEffect(() => {
    const fetchCurrentUser = async () => {
      try {
        const userInfo = await authApi.getCurrentUser();
        setUserName(userInfo.username || '管理员');
        // 处理角色显示
        if (userInfo.role) {
          const roleMap: Record<string, string> = {
            super_admin: '超级管理员',
            code_auditor: '安全审计人员',
            penetration_tester: '安全测试人员',
            developer: '开发人员',
            user: '需求人员',
            ADMIN: '管理员',
            USER: '需求人员'
          };
          setUserRole(roleMap[userInfo.role] || userInfo.role);
        } else if (userInfo.roles && userInfo.roles.length > 0) {
          setUserRole(userInfo.roles.map((role: { name?: string }) => role.name).join(', ') || '需求人员');
        } else {
          setUserRole('需求人员');
        }
      } catch (error) {
        console.error('获取用户信息失败:', error);
        // 保持默认值
      }
    };

    fetchCurrentUser();
  }, []);

  // 登出功能
  const handleLogout = () => {
    localStorage.removeItem('token');
    message.success('登出成功');
    navigate('/login');
    // 触发storage事件，让App组件更新认证状态
    window.dispatchEvent(new Event('storage'));
  };

  // 用户下拉菜单
  const userMenu = [
    {      key: '1',      label: (
        <div 
          style={{ display: 'flex', alignItems: 'center', cursor: 'pointer' }}
          onClick={() => navigate('/profile')} // 添加导航到个人信息页面
        >
          <InfoOutlined style={{ marginRight: 8 }} />
          <span>个人信息</span>
        </div>
      ),    },
    {
      key: '2',
      label: (
        <div style={{ display: 'flex', alignItems: 'center', cursor: 'pointer' }}>
          <SettingOutlined style={{ marginRight: 8 }} />
          <span>系统设置</span>
        </div>
      ),
    },
    {
      key: '3',
      label: (
        <div style={{ display: 'flex', alignItems: 'center', cursor: 'pointer', color: '#ff4d4f' }}>
          <LogoutOutlined style={{ marginRight: 8 }} />
          <span onClick={handleLogout}>退出登录</span>
        </div>
      ),
    },
  ];

  return (
    <Header
      className="app-topbar"
      style={{
        position: 'fixed',
        zIndex: 1000,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        background: 'rgba(255, 255, 255, 0.92)',
        backdropFilter: 'blur(10px)',
        padding: '0 24px',
        boxShadow: '0 8px 20px rgba(15, 23, 42, 0.08)',
        height: 64,
        borderBottom: '1px solid #eceff6',
        width: '100%',
        left: 0,
        right: 0
      }}
    >
      {/* 左侧：品牌标识和菜单按钮 */}
      <div className="app-topbar__left" style={{ display: 'flex', alignItems: 'center' }}>
        {/* 菜单按钮 */}
        <Button
          className="app-topbar__menu-button"
          type="text"
          icon={<MenuOutlined />}
          style={{
            fontSize: '20px',
            color: '#2563eb',
            marginRight: '16px',
            padding: '8px',
            borderRadius: 10,
            background: 'rgba(37, 99, 235, 0.1)'
          }}
          onClick={onMenuClick}
        />

        {/* 品牌标识 */}
        <div className="app-topbar__brand" style={{ display: 'flex', alignItems: 'center' }}>
          <div className="app-topbar__brand-mark" style={{
            width: 36,
            height: 36,
            background: 'linear-gradient(135deg, #2563eb 0%, #0f766e 100%)',
            borderRadius: 12,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            marginRight: 12,
            boxShadow: '0 8px 18px rgba(37, 99, 235, 0.28)'
          }}>
            <SafetyCertificateFilled style={{ color: 'white', fontSize: 20 }} />
          </div>
          <Text className="app-topbar__brand-label" style={{
            fontSize: 19,
            fontWeight: 'bold',
            color: '#1e3a8a',
            letterSpacing: 0.3
          }}>
            漏洞管理平台
          </Text>
        </div>
      </div>

      {/* 右侧：通知和用户信息 */}
      <Space className="app-topbar__actions" size="large" style={{ alignItems: 'center' }}>
        {/* 通知 */}
        <NotificationPanel />

        {/* 用户信息 */}
        <Dropdown
          menu={{ items: userMenu }}
          placement="bottomRight"
          arrow
          trigger={['click']}
        >
          <div className="app-topbar__user-trigger" style={{
            display: 'flex',
            alignItems: 'center',
            cursor: 'pointer',
            padding: '8px 10px',
            borderRadius: 10,
            border: '1px solid transparent',
            transition: 'background-color 0.3s, border-color 0.3s'
          }} onMouseEnter={(e) => {
               e.currentTarget.style.backgroundColor = '#f7f8ff';
               e.currentTarget.style.borderColor = '#dbeafe';
             }}
             onMouseLeave={(e) => {
               e.currentTarget.style.backgroundColor = 'transparent';
               e.currentTarget.style.borderColor = 'transparent';
             }}>
            <Avatar className="app-topbar__avatar" size={34} style={{ backgroundColor: '#2563eb', marginRight: 12 }}>
              {userName.charAt(0)}
            </Avatar>
            <div className="app-topbar__user-meta" style={{ textAlign: 'right' }}>
              <Text style={{ fontWeight: 600, color: '#2d3340' }}>{userName}</Text>
              <div style={{ fontSize: 12, color: '#8b94a7' }}>{userRole}</div>
            </div>
          </div>
        </Dropdown>
      </Space>
    </Header>
  );
};

export default Topbar;
