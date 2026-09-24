package com.audit.util;

/**
 * Action-level permission codes (also appear under menu parents in the catalog).
 * Spring authorities are {@code PERMISSION_} + code.toUpperCase().
 */
public final class ActionPermissions {

    public static final String VULNERABILITIES_CREATE = "vulnerabilities-create";
    public static final String VULNERABILITIES_EDIT = "vulnerabilities-edit";
    public static final String VULNERABILITIES_DELETE = "vulnerabilities-delete";
    public static final String VULNERABILITIES_IMPORT = "vulnerabilities-import";
    public static final String VULNERABILITIES_EXPORT = "vulnerabilities-export";
    public static final String VULNERABILITIES_ASSIGN = "vulnerabilities-assign";
    public static final String VULNERABILITIES_TRANSITION = "vulnerabilities-transition";
    public static final String VULNERABILITIES_SUBMIT_FIX = "vulnerabilities-submit-fix";
    public static final String VULNERABILITIES_IGNORE = "vulnerabilities-ignore";
    public static final String VULNERABILITIES_APPROVE = "vulnerabilities-approve";
    public static final String VULNERABILITIES_CLOSE = "vulnerabilities-close";
    public static final String VULNERABILITIES_CLOSE_NON_VULNERABILITY = "vulnerabilities-close-non-vulnerability";

    public static final String SYSTEMS_CREATE = "systems-create";
    public static final String SYSTEMS_EDIT = "systems-edit";
    public static final String SYSTEMS_DELETE = "systems-delete";
    public static final String SYSTEMS_IMPORT_CREATE = "systems-import-create";
    public static final String SYSTEMS_IMPORT_OVERWRITE = "systems-import-overwrite";
    public static final String SYSTEMS_PUSH_SAST = "systems-push-sast";
    public static final String HOST_ASSETS_IMPORT = "host-assets-import";
    public static final String HOST_ASSETS_IMPORT_CREATE = "host-assets-import-create";
    public static final String HOST_ASSETS_IMPORT_OVERWRITE = "host-assets-import-overwrite";

    public static final String PROJECTS_CREATE = "projects-create";
    public static final String PROJECTS_EDIT = "projects-edit";
    public static final String PROJECTS_DELETE = "projects-delete";

    public static final String USERS_MANAGE = "users-manage";
    public static final String ROLES_MANAGE = "roles-manage";
    public static final String SLA_POLICIES_MANAGE = "sla-policies-manage";
    public static final String TEMPLATES_MANAGE = "templates-manage";
    public static final String MAIL_CONFIG_MANAGE = "mail-config-manage";
    public static final String SAST_INTEGRATION_CONFIG_MANAGE = "sast-integration-config-manage";
    public static final String VULN_TAGS_MANAGE = "vuln-tags-manage";
    public static final String LOGS_VIEW = "logs-view";

    public static final String REPORTS_EXPORT = "reports-export";
    public static final String PASSWORD_AUDITS_MENU = "password-audits";
    public static final String PASSWORD_AUDITS_CREATE = "password-audits-create";
    public static final String PASSWORD_AUDITS_CANCEL = "password-audits-cancel";
    public static final String PASSWORD_AUDITS_EXPORT = "password-audits-export";
    public static final String PASSWORD_DICTIONARY_MANAGE = "password-dictionary-manage";

    public static final String VULNERABILITIES_MENU = "vulnerabilities";
    public static final String VULNERABILITY_APPROVALS_MENU = "vulnerability-approvals";

    public static final String CAN_VIEW_MY_VULNERABILITIES =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_VULNERABILITIES-MY')";

    public static final String CAN_VIEW_VULNERABILITIES =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_VULNERABILITIES') or "
                    + "hasAuthority('PERMISSION_VULNERABILITIES-CREATE') or "
                    + "hasAuthority('PERMISSION_VULNERABILITIES-EDIT') or "
                    + "hasAuthority('PERMISSION_VULNERABILITIES-DELETE') or "
                    + "hasAuthority('PERMISSION_VULNERABILITIES-IMPORT') or "
                    + "hasAuthority('PERMISSION_VULNERABILITIES-EXPORT') or "
                    + "hasAuthority('PERMISSION_VULNERABILITIES-ASSIGN') or "
                    + "hasAuthority('PERMISSION_VULNERABILITIES-CLOSE') or "
                    + "hasAuthority('PERMISSION_VULNERABILITIES-IGNORE') or "
                    + "hasAuthority('PERMISSION_VULNERABILITIES-APPROVE') or "
                    + "hasAuthority('PERMISSION_VULNERABILITIES-CLOSE-NON-VULNERABILITY') or "
                    + "hasAuthority('PERMISSION_VULNERABILITIES-VIEW-ALL') or "
                    + "hasAuthority('PERMISSION_VULNERABILITIES-VIEW-CODE-AUDIT') or "
                    + "hasAuthority('PERMISSION_VULNERABILITIES-VIEW-PENETRATION-TEST') or "
                    + "hasAuthority('PERMISSION_VULNERABILITIES-VIEW-MONITORING') or "
                    + "hasAuthority('PERMISSION_VULNERABILITIES-VIEW-SCAN') or "
                    + "hasAuthority('PERMISSION_VULNERABILITIES-VIEW-SCA') or "
                    + "hasAuthority('PERMISSION_VULNERABILITIES-VIEW-OTHER')";

    public static final String CAN_VIEW_VULNERABILITY_APPROVALS =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_VULNERABILITY-APPROVALS') or "
                    + "hasAuthority('PERMISSION_VULNERABILITIES-APPROVE') or "
                    + "hasAuthority('PERMISSION_VULNERABILITIES-IGNORE')";

    public static final String CAN_CREATE_VULNERABILITIES =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_VULNERABILITIES-CREATE')";
    public static final String CAN_EDIT_VULNERABILITIES =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_VULNERABILITIES-EDIT')";
    public static final String CAN_EDIT_VULNERABILITY =
            "hasRole('SUPER_ADMIN') or (hasAuthority('PERMISSION_VULNERABILITIES-EDIT') and "
                    + "(#p1 == null or #p1.retestResult == null "
                    + "or !#p1.retestResult.equalsIgnoreCase('passed') "
                    + "or hasAuthority('PERMISSION_VULNERABILITIES-CLOSE')))";
    public static final String CAN_DELETE_VULNERABILITIES =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_VULNERABILITIES-DELETE')";
    public static final String CAN_IMPORT_VULNERABILITIES =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_VULNERABILITIES-IMPORT')";
    public static final String CAN_EXPORT_VULNERABILITIES =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_VULNERABILITIES-EXPORT')";
    public static final String CAN_ASSIGN_VULNERABILITIES =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_VULNERABILITIES-ASSIGN')";
    public static final String CAN_TRANSITION_VULNERABILITIES =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_VULNERABILITIES-TRANSITION')";
    public static final String CAN_APPROVE_VULNERABILITIES =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_VULNERABILITIES-APPROVE')";

    public static final String CAN_BATCH_ADMIN_VULNERABILITY_ACTION =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_VULNERABILITIES-IGNORE') "
                    + "or hasAuthority('PERMISSION_VULNERABILITIES-CLOSE') "
                    + "or hasAuthority('PERMISSION_VULNERABILITIES-CLOSE-NON-VULNERABILITY')";

    public static final String CAN_TRANSITION_VULNERABILITY =
            "hasRole('SUPER_ADMIN') or "
                    + "(#p1 != null and #p1.toStatus != null "
                    + "and (#p1.assigneeId == null or hasAuthority('PERMISSION_VULNERABILITIES-ASSIGN')) and ("
                    + "(#p1.toStatus.equalsIgnoreCase('closed') and #p1.closeReasonType != null "
                    + "and #p1.closeReasonType.equalsIgnoreCase('non_vulnerability') "
                    + "and hasAuthority('PERMISSION_VULNERABILITIES-CLOSE-NON-VULNERABILITY')) or "
                    + "(#p1.toStatus.equalsIgnoreCase('closed') "
                    + "and (#p1.closeReasonType == null or !#p1.closeReasonType.equalsIgnoreCase('non_vulnerability')) "
                    + "and hasAuthority('PERMISSION_VULNERABILITIES-CLOSE')) or "
                    + "(#p1.toStatus.equalsIgnoreCase('pending_verify') "
                    + "and hasAuthority('PERMISSION_VULNERABILITIES-SUBMIT-FIX')) or "
                    + "(#p1.toStatus.equalsIgnoreCase('ignored') and hasAuthority('PERMISSION_VULNERABILITIES-IGNORE')) or "
                    + "((!#p1.toStatus.equalsIgnoreCase('closed') "
                    + "and !#p1.toStatus.equalsIgnoreCase('pending_verify') "
                    + "and !#p1.toStatus.equalsIgnoreCase('ignored')) "
                    + "and hasAuthority('PERMISSION_VULNERABILITIES-TRANSITION'))))";

    public static final String CAN_CREATE_SYSTEMS =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_SYSTEMS-CREATE')";
    public static final String CAN_EDIT_SYSTEMS =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_SYSTEMS-EDIT')";
    public static final String CAN_DELETE_SYSTEMS =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_SYSTEMS-DELETE')";
    public static final String CAN_DOWNLOAD_SYSTEM_IMPORT_TEMPLATE =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_SYSTEMS-IMPORT-CREATE') "
                    + "or hasAuthority('PERMISSION_SYSTEMS-IMPORT-OVERWRITE')";
    public static final String CAN_IMPORT_SYSTEMS =
            "hasRole('SUPER_ADMIN') or "
                    + "((#p1 == null or (!#p1.equalsIgnoreCase('overwrite') and !#p1.equalsIgnoreCase('cover'))) "
                    + "and hasAuthority('PERMISSION_SYSTEMS-IMPORT-CREATE')) or "
                    + "(#p1 != null and (#p1.equalsIgnoreCase('overwrite') or #p1.equalsIgnoreCase('cover')) "
                    + "and hasAuthority('PERMISSION_SYSTEMS-IMPORT-OVERWRITE'))";
    public static final String CAN_PUSH_SYSTEMS_TO_SAST =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_SYSTEMS-PUSH-SAST')";

    public static final String CAN_DOWNLOAD_HOST_ASSET_IMPORT_TEMPLATE =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_HOST-ASSETS-IMPORT-CREATE') "
                    + "or hasAuthority('PERMISSION_HOST-ASSETS-IMPORT-OVERWRITE') "
                    + "or hasAuthority('PERMISSION_HOST-ASSETS-IMPORT')";
    public static final String CAN_IMPORT_HOST_ASSETS =
            "hasRole('SUPER_ADMIN') or "
                    + "((#p1 == null or (!#p1.equalsIgnoreCase('overwrite') and !#p1.equalsIgnoreCase('cover'))) "
                    + "and (hasAuthority('PERMISSION_HOST-ASSETS-IMPORT-CREATE') "
                    + "or hasAuthority('PERMISSION_HOST-ASSETS-IMPORT'))) or "
                    + "(#p1 != null and (#p1.equalsIgnoreCase('overwrite') or #p1.equalsIgnoreCase('cover')) "
                    + "and (hasAuthority('PERMISSION_HOST-ASSETS-IMPORT-OVERWRITE') "
                    + "or hasAuthority('PERMISSION_HOST-ASSETS-IMPORT')))";

    public static final String CAN_CREATE_PROJECTS =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_PROJECTS-CREATE')";
    public static final String CAN_EDIT_PROJECTS =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_PROJECTS-EDIT')";
    public static final String CAN_DELETE_PROJECTS =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_PROJECTS-DELETE')";

    public static final String CAN_MANAGE_USERS =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_USERS-MANAGE')";
    public static final String CAN_MANAGE_ROLES =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_ROLES-MANAGE')";
    public static final String CAN_MANAGE_SLA_POLICIES =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_SLA-POLICIES-MANAGE')";
    public static final String CAN_MANAGE_TEMPLATES =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_TEMPLATES-MANAGE')";
    public static final String CAN_MANAGE_MAIL_CONFIG =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_MAIL-CONFIG-MANAGE')";
    public static final String CAN_MANAGE_SAST_INTEGRATION_CONFIG =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_SAST-INTEGRATION-CONFIG-MANAGE')";
    public static final String CAN_MANAGE_VULN_TAGS =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_VULN-TAGS-MANAGE')";
    public static final String CAN_VIEW_LOGS =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_LOGS-VIEW')";

    public static final String CAN_EXPORT_REPORTS =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_REPORTS-EXPORT')";

    public static final String CAN_VIEW_PASSWORD_AUDITS =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_PASSWORD-AUDITS') or "
                    + "hasAuthority('PERMISSION_PASSWORD-AUDITS-CREATE') or "
                    + "hasAuthority('PERMISSION_PASSWORD-AUDITS-CANCEL') or "
                    + "hasAuthority('PERMISSION_PASSWORD-AUDITS-EXPORT')";
    public static final String CAN_CREATE_PASSWORD_AUDITS =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_PASSWORD-AUDITS-CREATE')";
    public static final String CAN_CANCEL_PASSWORD_AUDITS =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_PASSWORD-AUDITS-CANCEL')";
    public static final String CAN_EXPORT_PASSWORD_AUDITS =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_PASSWORD-AUDITS-EXPORT')";
    public static final String CAN_MANAGE_PASSWORD_DICTIONARY =
            "hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_PASSWORD-DICTIONARY-MANAGE')";

    private ActionPermissions() {
    }

}
