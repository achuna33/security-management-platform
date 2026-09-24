import { useCallback, useEffect, useMemo, useState } from 'react';
import { authApi, vulnerabilityVisibilityApi } from '../services/api';
import {
  canViewDiscoveryTypeTab,
  DISCOVERY_TYPE_TABS,
  type DiscoveryTypeTab,
  getVisibleDiscoveryTypeTabs,
  hasAnyDiscoveryTypeTabPermission,
  resolveDefaultDiscoveryTypeTab,
} from '../config/discoveryTypes';

/** Action permission codes (aligned with backend ActionPermissions). */
export const ACTION_PERMISSIONS = {
  VULNERABILITIES: 'vulnerabilities',
  VULNERABILITIES_MY: 'vulnerabilities-my',
  VULNERABILITY_APPROVALS: 'vulnerability-approvals',
  VULNERABILITIES_CREATE: 'vulnerabilities-create',
  VULNERABILITIES_EDIT: 'vulnerabilities-edit',
  VULNERABILITIES_DELETE: 'vulnerabilities-delete',
  VULNERABILITIES_IMPORT: 'vulnerabilities-import',
  VULNERABILITIES_EXPORT: 'vulnerabilities-export',
  VULNERABILITIES_ASSIGN: 'vulnerabilities-assign',
  VULNERABILITIES_TRANSITION: 'vulnerabilities-transition',
  VULNERABILITIES_SUBMIT_FIX: 'vulnerabilities-submit-fix',
  VULNERABILITIES_IGNORE: 'vulnerabilities-ignore',
  VULNERABILITIES_APPROVE: 'vulnerabilities-approve',
  VULNERABILITIES_CLOSE: 'vulnerabilities-close',
  VULNERABILITIES_CLOSE_NON_VULNERABILITY: 'vulnerabilities-close-non-vulnerability',
  VULNERABILITIES_VIEW_ALL: 'vulnerabilities-view-all',
  VULNERABILITIES_VIEW_CODE_AUDIT: 'vulnerabilities-view-code-audit',
  VULNERABILITIES_VIEW_PENETRATION_TEST: 'vulnerabilities-view-penetration-test',
  VULNERABILITIES_VIEW_MONITORING: 'vulnerabilities-view-monitoring',
  VULNERABILITIES_VIEW_SCAN: 'vulnerabilities-view-scan',
  VULNERABILITIES_VIEW_SCA: 'vulnerabilities-view-sca',
  VULNERABILITIES_VIEW_OTHER: 'vulnerabilities-view-other',
  SYSTEMS_CREATE: 'systems-create',
  SYSTEMS_EDIT: 'systems-edit',
  SYSTEMS_DELETE: 'systems-delete',
  SYSTEMS_IMPORT_CREATE: 'systems-import-create',
  SYSTEMS_IMPORT_OVERWRITE: 'systems-import-overwrite',
  SYSTEMS_PUSH_SAST: 'systems-push-sast',
  HOST_ASSETS_IMPORT: 'host-assets-import',
  HOST_ASSETS_IMPORT_CREATE: 'host-assets-import-create',
  HOST_ASSETS_IMPORT_OVERWRITE: 'host-assets-import-overwrite',
  PROJECTS_CREATE: 'projects-create',
  PROJECTS_EDIT: 'projects-edit',
  PROJECTS_DELETE: 'projects-delete',
  USERS_MANAGE: 'users-manage',
  ROLES_MANAGE: 'roles-manage',
  SLA_POLICIES_MANAGE: 'sla-policies-manage',
  TEMPLATES_MANAGE: 'templates-manage',
  MAIL_CONFIG_MANAGE: 'mail-config-manage',
  SAST_INTEGRATION_CONFIG_MANAGE: 'sast-integration-config-manage',
  VULN_TAGS_MANAGE: 'vuln-tags-manage',
  LOGS_VIEW: 'logs-view',
  REPORTS_EXPORT: 'reports-export',
  PASSWORD_AUDITS: 'password-audits',
  PASSWORD_AUDITS_CREATE: 'password-audits-create',
  PASSWORD_AUDITS_CANCEL: 'password-audits-cancel',
  PASSWORD_AUDITS_EXPORT: 'password-audits-export',
  PASSWORD_DICTIONARY_MANAGE: 'password-dictionary-manage',
} as const;

export function useActionPermissions() {
  const [codes, setCodes] = useState<Set<string>>(new Set());
  const [role, setRole] = useState('');
  const [capability, setCapability] = useState('');
  const [loaded, setLoaded] = useState(false);
  const [policyTabs, setPolicyTabs] = useState<DiscoveryTypeTab[] | null>(null);

  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const [userInfo, effectiveTabs] = await Promise.all([
          authApi.getCurrentUser(),
          vulnerabilityVisibilityApi.getEffectiveTabs(),
        ]) as [
          { role?: string; capability?: string; permissions?: { code?: string }[] },
          Array<{ discoveryType?: string; visible?: boolean }>,
        ];
        if (cancelled) return;
        if (userInfo?.role) {
          setRole(userInfo.role);
        }
        if (userInfo?.capability) {
          setCapability(userInfo.capability);
        }
        const next = new Set<string>();
        (userInfo?.permissions || []).forEach((p) => {
          if (p?.code) next.add(p.code.toLowerCase());
        });
        setCodes(next);
        const tabs = (effectiveTabs || [])
          .filter((tab) => tab.visible !== false)
          .map((tab) => DISCOVERY_TYPE_TABS.find((item) => item.value === (
            tab.discoveryType === '*' ? '__all__' : tab.discoveryType
          )))
          .filter((tab): tab is DiscoveryTypeTab => Boolean(tab));
        setPolicyTabs(tabs);
      } catch {
        if (!cancelled) {
          setCodes(new Set());
          setPolicyTabs(null);
        }
      } finally {
        if (!cancelled) setLoaded(true);
      }
    };
    load();
    const refresh = () => {
      setLoaded(false);
      load();
    };
    window.addEventListener('permissions-changed', refresh);
    return () => {
      cancelled = true;
      window.removeEventListener('permissions-changed', refresh);
    };
  }, []);

  const can = useCallback(
    (code: string) => {
      if (role === 'super_admin') return true;
      return codes.has(code.toLowerCase());
    },
    [codes, role],
  );

  const canAny = useCallback(
    (permissionCodes: string[]) => {
      if (role === 'super_admin') return true;
      return permissionCodes.some((code) => codes.has(code.toLowerCase()));
    },
    [codes, role],
  );

  const canTransitionVulnerabilityTo = useCallback(
    (toStatus?: string) => {
      const normalizedStatus = (toStatus || '').toLowerCase();
      if (normalizedStatus === 'closed') return can(ACTION_PERMISSIONS.VULNERABILITIES_CLOSE);
      if (normalizedStatus === 'pending_verify') return can(ACTION_PERMISSIONS.VULNERABILITIES_SUBMIT_FIX);
      if (normalizedStatus === 'ignored') return can(ACTION_PERMISSIONS.VULNERABILITIES_IGNORE);
      return can(ACTION_PERMISSIONS.VULNERABILITIES_TRANSITION);
    },
    [can],
  );

  const canImportSystems = useCallback(
    (mode?: string) => {
      const normalizedMode = (mode || 'create').toLowerCase();
      if (normalizedMode === 'overwrite' || normalizedMode === 'cover') {
        return can(ACTION_PERMISSIONS.SYSTEMS_IMPORT_OVERWRITE);
      }
      return can(ACTION_PERMISSIONS.SYSTEMS_IMPORT_CREATE);
    },
    [can],
  );

  const isSuperAdmin = role === 'super_admin';
  // 与后端 VulnerabilityAuthorization.isAuditorOrAbove 同口径：
  // 管理员/安全能力角色（含自定义安全角色）可发起复测等安全操作；capability 缺失时回退内置角色码判断。
  const isSecurityRoleOrAdmin = capability === 'admin' || capability === 'auditor'
    || role === 'super_admin' || role === 'code_auditor' || role === 'penetration_tester';
  const hasDiscoveryTypeTabRestrictions = useMemo(
    () => {
      if (policyTabs !== null) {
        return !policyTabs.some((tab) => tab.value === '__all__') && !isSuperAdmin;
      }
      return hasAnyDiscoveryTypeTabPermission(can, isSuperAdmin) && !isSuperAdmin;
    },
    [can, isSuperAdmin, policyTabs],
  );
  const visibleDiscoveryTypeTabs = useMemo(
    () => policyTabs !== null ? policyTabs : getVisibleDiscoveryTypeTabs(can, isSuperAdmin),
    [can, isSuperAdmin, policyTabs],
  );
  const canViewDiscoveryTypeTabByValue = useCallback(
    (tabValue: string) => {
      if (policyTabs !== null) {
        return policyTabs.some((tab) => tab.value === tabValue);
      }
      return canViewDiscoveryTypeTab(tabValue, can, isSuperAdmin);
    },
    [can, isSuperAdmin, policyTabs],
  );
  const resolveVisibleDiscoveryTypeTab = useCallback(
    (preferred?: string) => {
      if (policyTabs !== null) {
        if (preferred && policyTabs.some((tab) => tab.value === preferred)) return preferred;
        return policyTabs[0]?.value || '__all__';
      }
      return resolveDefaultDiscoveryTypeTab(can, isSuperAdmin, preferred);
    },
    [can, isSuperAdmin, policyTabs],
  );

  return {
    loaded,
    role,
    capability,
    isSuperAdmin,
    isSecurityRoleOrAdmin,
    can,
    canAny,
    hasDiscoveryTypeTabRestrictions,
    visibleDiscoveryTypeTabs,
    canViewDiscoveryTypeTabByValue,
    resolveVisibleDiscoveryTypeTab,
    canTransitionVulnerabilityTo,
    canImportSystems,
    canCreateVulnerabilities: can(ACTION_PERMISSIONS.VULNERABILITIES_CREATE),
    canEditVulnerabilities: can(ACTION_PERMISSIONS.VULNERABILITIES_EDIT),
    canDeleteVulnerabilities: can(ACTION_PERMISSIONS.VULNERABILITIES_DELETE),
    canImportVulnerabilities: can(ACTION_PERMISSIONS.VULNERABILITIES_IMPORT),
    canExportVulnerabilities: can(ACTION_PERMISSIONS.VULNERABILITIES_EXPORT),
    canAssignVulnerabilities: can(ACTION_PERMISSIONS.VULNERABILITIES_ASSIGN),
    canTransitionVulnerabilities: can(ACTION_PERMISSIONS.VULNERABILITIES_TRANSITION),
    canSubmitFixVulnerabilities: can(ACTION_PERMISSIONS.VULNERABILITIES_SUBMIT_FIX),
    canIgnoreVulnerabilities: can(ACTION_PERMISSIONS.VULNERABILITIES_IGNORE),
    canApproveVulnerabilities: can(ACTION_PERMISSIONS.VULNERABILITIES_APPROVE),
    canCloseVulnerabilities: can(ACTION_PERMISSIONS.VULNERABILITIES_CLOSE),
    canCloseNonVulnerability: can(ACTION_PERMISSIONS.VULNERABILITIES_CLOSE_NON_VULNERABILITY),
    canBatchAdminVulnerabilityAction:
      isSuperAdmin
      || can(ACTION_PERMISSIONS.VULNERABILITIES_IGNORE)
      || can(ACTION_PERMISSIONS.VULNERABILITIES_CLOSE)
      || can(ACTION_PERMISSIONS.VULNERABILITIES_CLOSE_NON_VULNERABILITY),
    canCreateSystems: can(ACTION_PERMISSIONS.SYSTEMS_CREATE),
    canEditSystems: can(ACTION_PERMISSIONS.SYSTEMS_EDIT),
    canDeleteSystems: can(ACTION_PERMISSIONS.SYSTEMS_DELETE),
    canImportCreateSystems: can(ACTION_PERMISSIONS.SYSTEMS_IMPORT_CREATE),
    canImportOverwriteSystems: can(ACTION_PERMISSIONS.SYSTEMS_IMPORT_OVERWRITE),
    canPushSystemsToSast: can(ACTION_PERMISSIONS.SYSTEMS_PUSH_SAST),
    canImportHostAssets:
      can(ACTION_PERMISSIONS.HOST_ASSETS_IMPORT_CREATE)
      || can(ACTION_PERMISSIONS.HOST_ASSETS_IMPORT_OVERWRITE)
      || can(ACTION_PERMISSIONS.HOST_ASSETS_IMPORT),
    canImportCreateHostAssets:
      can(ACTION_PERMISSIONS.HOST_ASSETS_IMPORT_CREATE)
      || can(ACTION_PERMISSIONS.HOST_ASSETS_IMPORT),
    canImportOverwriteHostAssets:
      can(ACTION_PERMISSIONS.HOST_ASSETS_IMPORT_OVERWRITE)
      || can(ACTION_PERMISSIONS.HOST_ASSETS_IMPORT),
    canCreateProjects: can(ACTION_PERMISSIONS.PROJECTS_CREATE),
    canEditProjects: can(ACTION_PERMISSIONS.PROJECTS_EDIT),
    canDeleteProjects: can(ACTION_PERMISSIONS.PROJECTS_DELETE),
    canManageUsers: can(ACTION_PERMISSIONS.USERS_MANAGE),
    canManageRoles: can(ACTION_PERMISSIONS.ROLES_MANAGE),
    canManageSlaPolicies: can(ACTION_PERMISSIONS.SLA_POLICIES_MANAGE),
    canManageTemplates: can(ACTION_PERMISSIONS.TEMPLATES_MANAGE),
    canManageMailConfig: can(ACTION_PERMISSIONS.MAIL_CONFIG_MANAGE),
    canManageSastIntegrationConfig: can(ACTION_PERMISSIONS.SAST_INTEGRATION_CONFIG_MANAGE),
    canManageVulnTags: can(ACTION_PERMISSIONS.VULN_TAGS_MANAGE),
    canViewLogs: can(ACTION_PERMISSIONS.LOGS_VIEW),
    canExportReports: can(ACTION_PERMISSIONS.REPORTS_EXPORT),
    canViewPasswordAudits:
      can(ACTION_PERMISSIONS.PASSWORD_AUDITS)
      || can(ACTION_PERMISSIONS.PASSWORD_AUDITS_CREATE)
      || can(ACTION_PERMISSIONS.PASSWORD_AUDITS_CANCEL)
      || can(ACTION_PERMISSIONS.PASSWORD_AUDITS_EXPORT),
    canCreatePasswordAudits: can(ACTION_PERMISSIONS.PASSWORD_AUDITS_CREATE),
    canCancelPasswordAudits: can(ACTION_PERMISSIONS.PASSWORD_AUDITS_CANCEL),
    canExportPasswordAudits: can(ACTION_PERMISSIONS.PASSWORD_AUDITS_EXPORT),
    canManagePasswordDictionary: can(ACTION_PERMISSIONS.PASSWORD_DICTIONARY_MANAGE),
  };
}
