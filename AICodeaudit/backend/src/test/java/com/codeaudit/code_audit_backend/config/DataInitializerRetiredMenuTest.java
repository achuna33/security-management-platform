package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.model.MenuEntity;
import com.codeaudit.code_audit_backend.repository.ComponentIgnoreRuleRepository;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.MenuRepository;
import com.codeaudit.code_audit_backend.repository.PermissionRepository;
import com.codeaudit.code_audit_backend.repository.RoleMenuRepository;
import com.codeaudit.code_audit_backend.repository.RolePermissionRepository;
import com.codeaudit.code_audit_backend.repository.RoleRepository;
import com.codeaudit.code_audit_backend.repository.UserRepository;
import com.codeaudit.code_audit_backend.service.UserService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.core.env.Environment;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 退役菜单在存量库上的处理（TODO-234）：启动时把 seedMenu 早先插入的「代码仓库」菜单行置为禁用，
 * 且不再重新播种；只改 enabled 标志，不删菜单行。
 */
@ExtendWith(MockitoExtension.class)
class DataInitializerRetiredMenuTest {

    private static final String RETIRED = "repositories";

    @Mock
    private Environment environment;
    @Mock
    private UserService userService;
    @Mock
    private EnvVariableRepository envVariableRepository;
    @Mock
    private RoleRepository roleRepository;
    @Mock
    private MenuRepository menuRepository;
    @Mock
    private PermissionRepository permissionRepository;
    @Mock
    private RoleMenuRepository roleMenuRepository;
    @Mock
    private RolePermissionRepository rolePermissionRepository;
    @Mock
    private UserRepository userRepository;
    @Mock
    private ComponentIgnoreRuleRepository componentIgnoreRuleRepository;

    @InjectMocks
    private DataInitializer initializer;

    @Test
    void run_shouldDisableLegacyRetiredMenuWithoutDeletingOrReseedingIt() throws Exception {
        MenuEntity legacy = menu(RETIRED);
        legacy.setEnabled(true);
        givenRetiredMenuRow(legacy);

        initializer.run(null);

        ArgumentCaptor<MenuEntity> captor = ArgumentCaptor.forClass(MenuEntity.class);
        verify(menuRepository, atLeastOnce()).save(captor.capture());
        assertTrue(captor.getAllValues().stream().anyMatch(saved ->
                RETIRED.equals(saved.getMenuKey()) && Boolean.FALSE.equals(saved.getEnabled())));
        verify(menuRepository, never()).save(argThat(saved -> saved != null
                && RETIRED.equals(saved.getMenuKey()) && !Boolean.FALSE.equals(saved.getEnabled())));
        verify(menuRepository, never()).delete(org.mockito.Mockito.any(MenuEntity.class));
    }

    @Test
    void run_shouldLeaveAlreadyDisabledRetiredMenuUntouched() throws Exception {
        MenuEntity legacy = menu(RETIRED);
        legacy.setEnabled(false);
        givenRetiredMenuRow(legacy);

        initializer.run(null);

        assertFalse(legacy.getEnabled());
        verify(menuRepository, never()).save(argThat(saved -> saved != null && RETIRED.equals(saved.getMenuKey())));
    }

    /**
     * 启动过程会对全部种子菜单逐个查找；这里只让退役键命中存量行，其余菜单视为不存在（会被正常播种）。
     * 用应答式桩而不是按字面量打桩：严格桩模式下参数不一致会在第一次查找时抛错，并被 run() 的 try/catch 吞掉。
     */
    private void givenRetiredMenuRow(MenuEntity row) {
        when(menuRepository.findByMenuKey(anyString())).thenAnswer(invocation ->
                RETIRED.equals(invocation.getArgument(0))
                        ? Optional.of(row)
                        : Optional.<MenuEntity>empty());
    }

    private MenuEntity menu(String key) {
        MenuEntity menu = new MenuEntity();
        menu.setMenuKey(key);
        menu.setMenuName("代码仓库");
        menu.setPath("/" + key);
        return menu;
    }
}
