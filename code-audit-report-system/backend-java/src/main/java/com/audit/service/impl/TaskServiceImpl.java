package com.audit.service.impl;

import com.audit.model.Task;
import com.audit.repository.TaskRepository;
import com.audit.service.TaskService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import java.util.List;

@Service
public class TaskServiceImpl implements TaskService {
    
    @Autowired
    private TaskRepository taskRepository;
    
    @Override
    public Task saveTask(Task task) {
        return taskRepository.save(task);
    }
    
    @Override
    public List<Task> saveTasks(List<Task> tasks) {
        return taskRepository.saveAll(tasks);
    }
    
    @Override
    public List<Task> getAllTasks() {
        return taskRepository.findAll();
    }
    
    @Override
    public Task getTaskByCode(Integer code) {
        return taskRepository.findByCode(code);
    }
    
    @Override
    public void deleteAllTasks() {
        taskRepository.deleteAll();
    }
}