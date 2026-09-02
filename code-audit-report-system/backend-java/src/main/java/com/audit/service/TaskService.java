package com.audit.service;

import com.audit.model.Task;
import java.util.List;

public interface TaskService {
    // 保存任务
    Task saveTask(Task task);
    
    // 批量保存任务
    List<Task> saveTasks(List<Task> tasks);
    
    // 获取所有任务
    List<Task> getAllTasks();
    
    // 根据任务编码获取任务
    Task getTaskByCode(Integer code);
    
    // 删除所有任务
    void deleteAllTasks();
}