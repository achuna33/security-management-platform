package com.audit.controller;

import com.audit.dto.ProjectDTO;
import com.audit.dto.ProjectResponseDTO;
import com.audit.model.Project;
import com.audit.model.User;
import com.audit.service.BusinessLineAccessService;
import com.audit.service.ProjectService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class ProjectControllerTest {

    private ProjectService projectService;
    private BusinessLineAccessService businessLineAccessService;
    private ProjectController controller;

    @BeforeEach
    void setUp() {
        projectService = mock(ProjectService.class);
        businessLineAccessService = mock(BusinessLineAccessService.class);
        controller = new ProjectController(projectService, businessLineAccessService);

        User currentUser = user(1L, "admin");
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(currentUser, null, currentUser.getAuthorities()));
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void createProject_acceptsBusinessOwnerName() {
        ProjectDTO dto = projectDto();
        dto.setOwner("吴伟");
        when(projectService.createProject(any(Project.class))).thenAnswer(invocation -> {
            Project project = invocation.getArgument(0);
            project.setId(100L);
            return project;
        });

        ResponseEntity<ProjectResponseDTO> response = controller.createProject(dto);

        assertEquals(HttpStatus.CREATED, response.getStatusCode());
        assertEquals("吴伟", response.getBody().getOwnerName());
        verify(businessLineAccessService).assertSystemAccessible(any(User.class), any(Long.class));
    }

    @Test
    void getProject_usesSystemOwnerForHistoricalProjectWithoutOwnerName() {
        Project project = new Project();
        project.setId(100L);
        project.setName("标准联合贷业务系统");
        com.audit.model.System system = new com.audit.model.System();
        system.setId(963L);
        system.setSystemOwner("吴伟");
        project.setSystem(system);
        when(projectService.getAccessibleProjectById(any(Long.class), any(User.class)))
                .thenReturn(java.util.Optional.of(project));

        ResponseEntity<ProjectResponseDTO> response = controller.getProjectById("100");

        assertEquals(HttpStatus.OK, response.getStatusCode());
        assertEquals("吴伟", response.getBody().getOwnerName());
    }

    private ProjectDTO projectDto() {
        ProjectDTO dto = new ProjectDTO();
        dto.setName("标准联合贷业务系统");
        dto.setSystemId(963L);
        dto.setStatus("active");
        return dto;
    }

    private User user(Long id, String username) {
        User user = new User();
        user.setId(id);
        user.setUsername(username);
        user.setStatus(User.UserStatus.active);
        return user;
    }
}
