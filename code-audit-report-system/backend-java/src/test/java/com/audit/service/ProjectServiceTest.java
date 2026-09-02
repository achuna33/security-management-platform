package com.audit.service;

import com.audit.model.Project;
import com.audit.repository.ProjectRepository;
import com.audit.repository.SystemRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ProjectServiceTest {

    @Mock
    private ProjectRepository projectRepository;
    @Mock
    private SystemRepository systemRepository;
    @InjectMocks
    private ProjectService projectService;

    @Test
    void createProject_rejectsDuplicateSubsystem() {
        com.audit.model.System system = new com.audit.model.System();
        system.setId(963L);
        Project input = new Project();
        input.setName("标准联合贷业务系统");
        input.setSystem(system);

        Project existing = new Project();
        existing.setId(88L);
        when(projectRepository.findBySystemId(963L)).thenReturn(Optional.of(existing));

        IllegalArgumentException error = assertThrows(
                IllegalArgumentException.class, () -> projectService.createProject(input));

        assertEquals("该子系统已创建审计项目，请勿重复创建", error.getMessage());
        verify(projectRepository, never()).save(input);
    }

    @Test
    void updateProject_persistsChangedSubsystem() {
        com.audit.model.System oldSystem = new com.audit.model.System();
        oldSystem.setId(10L);
        Project existing = new Project();
        existing.setId(88L);
        existing.setSystem(oldSystem);

        com.audit.model.System newSystemReference = new com.audit.model.System();
        newSystemReference.setId(20L);
        com.audit.model.System newSystem = new com.audit.model.System();
        newSystem.setId(20L);
        newSystem.setSystemName("新系统");
        Project input = new Project();
        input.setName("新系统");
        input.setSystem(newSystemReference);

        when(projectRepository.findById(88L)).thenReturn(Optional.of(existing));
        when(projectRepository.findBySystemId(20L)).thenReturn(Optional.empty());
        when(systemRepository.findById(20L)).thenReturn(Optional.of(newSystem));
        when(projectRepository.save(existing)).thenReturn(existing);

        Project result = projectService.updateProject(88L, input);

        assertEquals(20L, result.getSystem().getId());
        verify(projectRepository).save(existing);
    }
}
