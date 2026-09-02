import React from 'react';
import { Button, Result } from 'antd';
import { useNavigate } from 'react-router-dom';
import { useActionPermissions } from '../hooks/useActionPermissions';
import PageLoader from './PageLoader';

interface AccessGuardProps {
  children: React.ReactNode;
  permission?: string;
  /** Grant access when the user owns at least one of these permission codes. */
  anyPermissions?: string[];
  roles?: string[];
}

const AccessGuard: React.FC<AccessGuardProps> = ({
  children,
  permission,
  anyPermissions,
  roles,
}) => {
  const navigate = useNavigate();
  const { loaded, role, can, canAny } = useActionPermissions();

  if (!loaded) {
    return <PageLoader />;
  }

  const roleAllowed = !roles?.length || roles.includes(role);
  const permissionAllowed = anyPermissions?.length
    ? canAny(anyPermissions)
    : !permission || can(permission);

  if (!roleAllowed || !permissionAllowed) {
    return (
      <Result
        status="403"
        title="无权访问"
        subTitle="当前账号缺少访问该页面所需的操作权限。"
        extra={
          <Button type="primary" onClick={() => navigate('/dashboard')}>
            返回仪表盘
          </Button>
        }
      />
    );
  }

  return <>{children}</>;
};

export default AccessGuard;
