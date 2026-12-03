package com.codeaudit.code_audit_backend.config;

import org.junit.jupiter.api.Test;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 退役菜单登记（TODO-234「代码仓库」页面与接口下线）：退役键不得出现在任何默认授权里。
 */
class RbacDefaultsTest {

    @Test
    void repositoriesMenuIsRegisteredAsRetired() {
        assertTrue(RbacDefaults.RETIRED_MENU_KEYS.contains("repositories"));
    }

    @Test
    void defaultGrantsNeverReferenceRetiredMenus() {
        assertTrue(Collections.disjoint(RbacDefaults.ADMIN_MENUS, RbacDefaults.RETIRED_MENU_KEYS),
                "ADMIN 默认菜单不得包含退役菜单");
        assertTrue(Collections.disjoint(RbacDefaults.USER_MENUS, RbacDefaults.RETIRED_MENU_KEYS),
                "USER 默认菜单不得包含退役菜单");
        assertFalse(RbacDefaults.ADMIN_MENUS.contains("repositories"));
        assertFalse(RbacDefaults.USER_MENUS.contains("repositories"));
    }
}
