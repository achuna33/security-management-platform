import React, { useEffect, useMemo, useState } from 'react';
import { Badge, Menu, Typography, message } from 'antd';
import type { MenuProps } from 'antd';
import {
  AppstoreOutlined,
  ApartmentOutlined,
  AuditOutlined,
  BugOutlined,
  ClockCircleOutlined,
  DashboardOutlined,
  FileTextOutlined,
  FolderOutlined,
  FormOutlined,
  LogoutOutlined,
  ReadOutlined,
  RobotOutlined,
  SafetyOutlined,
  SettingOutlined,
  TeamOutlined,
  UnorderedListOutlined,
} from '@ant-design/icons';
import { useLocation, useNavigate } from 'react-router-dom';
import { authApi, vulnerabilityApi } from '../services/api';
import { menuGroups, type MenuItem as ConfigMenuItem } from '../config/menuConfig';

const { Text } = Typography;

type MenuItem = ConfigMenuItem;

interface SidebarProps {
  onClose: () => void;
}

const ICON_MAP: Record<string, React.ReactNode> = {
  Dashboard: <DashboardOutlined />,
  Security: <SafetyOutlined />,
  SmartToy: <RobotOutlined />,
  Folder: <FolderOutlined />,
  Description: <FileTextOutlined />,
  Domain: <AppstoreOutlined />,
  Task: <UnorderedListOutlined />,
  FileCopy: <FileTextOutlined />,
  People: <TeamOutlined />,
  Settings: <SettingOutlined />,
  BugReport: <BugOutlined />,
  AccountCircle: <TeamOutlined />,
  Article: <ReadOutlined />,
  Assignment: <FormOutlined />,
  Approval: <AuditOutlined />,
  Business: <ApartmentOutlined />,
  Schedule: <ClockCircleOutlined />,
  AdminPanelSettings: <SettingOutlined />,
};

const Sidebar: React.FC<SidebarProps> = ({ onClose }) => {
  const location = useLocation();
  const navigate = useNavigate();
  const [openKeys, setOpenKeys] = useState<string[]>(['应用系统', '平台设置']);
  const [userPermissions, setUserPermissions] = useState<Set<string>>(new Set());
  const [userRole, setUserRole] = useState<string>('');
  const [myVulnCount, setMyVulnCount] = useState(0);

  useEffect(() => {
    const fetchUserPermissions = async () => {
      try {
        const userInfo = await authApi.getCurrentUser();
        if (userInfo?.permissions) {
          const permissionsSet = new Set<string>(
            userInfo.permissions
              .filter((p: { code?: string }) => p?.code)
              .map((p: { code: string }) => p.code.toUpperCase()),
          );
          setUserPermissions(permissionsSet);
        }
        if (userInfo?.role) {
          setUserRole(userInfo.role);
          if (userInfo.role === 'developer') {
            try {
              const counts = await vulnerabilityApi.getMyVulnerabilityCount();
              setMyVulnCount(counts?.totalActive ?? 0);
            } catch {
              setMyVulnCount(0);
            }
          }
        }
      } catch (error) {
        console.error('获取用户权限失败:', error);
      }
    };

    fetchUserPermissions();
  }, [location.pathname]);

  const hasPermission = (item: MenuItem) => {
    if (userRole === 'super_admin') return true;
    if (item.roles?.length) return item.roles.includes(userRole);
    if (userRole === 'developer') return false;
    if (!item.permission) return true;
    return userPermissions.has(item.permission.toUpperCase());
  };

  const filterMenuItems = (items: MenuItem[]): MenuItem[] =>
    items
      .filter((item) => hasPermission(item))
      .map((item) => {
        if (!item.children?.length) return item;
        const children = filterMenuItems(item.children);
        return children.length ? { ...item, children } : null;
      })
      .filter(Boolean) as MenuItem[];

  const filteredMenuGroups = useMemo(
    () =>
      menuGroups
        .map((group) => ({
          ...group,
          items: filterMenuItems([...group.items]),
        }))
        .filter((group) => group.items.length > 0),
    [userPermissions, userRole],
  );

  const buildMenuLabel = (item: MenuItem) => {
    if (item.path === '/vulnerabilities/my' && myVulnCount > 0) {
      return (
        <span className="sidebar-menu-label">
          {item.text}
          <Badge count={myVulnCount} size="small" />
        </span>
      );
    }
    return item.text;
  };

  const menuItems: MenuProps['items'] = useMemo(() => {
    const items: MenuProps['items'] = [];

    filteredMenuGroups.forEach((group) => {
      items.push({
        type: 'group',
        key: group.title,
        label: group.title,
      });

      group.items.forEach((item) => {
        if (item.children?.length) {
          items.push({
            key: item.text,
            icon: ICON_MAP[item.icon] ?? <DashboardOutlined />,
            label: item.text,
            children: item.children.map((child) => ({
              key: child.path ?? child.text,
              icon: ICON_MAP[child.icon] ?? <DashboardOutlined />,
              label: buildMenuLabel(child),
              disabled: child.disabled,
            })),
          });
          return;
        }

        items.push({
          key: item.path ?? item.text,
          icon: ICON_MAP[item.icon] ?? <DashboardOutlined />,
          label: buildMenuLabel(item),
          disabled: item.disabled,
        });
      });
    });

    return items;
  }, [filteredMenuGroups, myVulnCount]);

  const selectedKeys = useMemo(() => {
    const paths: string[] = [];
    const collectPaths = (items: MenuItem[]) => {
      items.forEach((item) => {
        if (item.path) paths.push(item.path);
        if (item.children) collectPaths(item.children);
      });
    };
    filteredMenuGroups.forEach((group) => collectPaths(group.items));
    const matched = paths
      .filter((path) => location.pathname === path || location.pathname.startsWith(`${path}/`))
      .sort((a, b) => b.length - a.length)[0];
    return matched ? [matched] : [];
  }, [filteredMenuGroups, location.pathname]);

  const handleMenuClick: MenuProps['onClick'] = ({ key }) => {
    if (!key.startsWith('/')) return;
    const findDisabled = (items: MenuItem[]): boolean => {
      for (const item of items) {
        if (item.path === key && item.disabled) return true;
        if (item.children && findDisabled(item.children)) return true;
      }
      return false;
    };
    for (const group of menuGroups) {
      if (findDisabled(group.items)) return;
    }
    navigate(key);
    onClose();
  };

  const handleLogout = () => {
    localStorage.removeItem('token');
    localStorage.removeItem('refreshToken');
    localStorage.removeItem('tokenExpiresAt');
    message.success('登出成功');
    navigate('/login');
    window.dispatchEvent(new Event('storage'));
  };

  return (
    <aside className="app-sidebar">
      <div className="app-sidebar__header">
        <Text strong style={{ color: '#fff', fontSize: 15 }}>
          漏洞管理平台
        </Text>
      </div>

      <Menu
        mode="inline"
        className="app-sidebar__menu"
        items={menuItems}
        selectedKeys={selectedKeys}
        openKeys={openKeys}
        onOpenChange={setOpenKeys}
        onClick={handleMenuClick}
      />

      <button type="button" className="app-sidebar__logout" onClick={handleLogout}>
        <LogoutOutlined />
        <span>退出登录</span>
      </button>
    </aside>
  );
};

export default Sidebar;
