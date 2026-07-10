package com.audit.controller;
import com.audit.model.Task;
import com.audit.service.TaskService;
import com.audit.service.CodingTokenService;
import com.audit.util.CodingUtils;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.List;

/**
 * 事项管理控制器
 */
@RestController
@RequestMapping("/api/tasks")
public class TaskController {

    @Autowired
    private TaskService taskService;

    @Autowired
    private CodingTokenService codingTokenService;

    /**
     * 同步事项信息
     * 接口实现为空，仅返回成功响应
     * @return 成功响应
     */
    @PostMapping("/sync")
    public ResponseEntity<?> syncTasks() {
        try {
            // 获取Coding token
            String token = codingTokenService.getCodingToken();
            // 构建并获取任务列表
            String response = CodingUtils.buildTaskListApiUrl(token);
            
            // 解析响应数据并保存到数据库
            saveTasksToDatabase(response);
            
            // 解析响应数据为JSON对象后返回
            ObjectMapper objectMapper = new ObjectMapper();
            JsonNode responseObj = objectMapper.readTree(response);
            return ResponseEntity.ok(responseObj);
        } catch (Exception e) {
            e.printStackTrace();
            return ResponseEntity.status(500).body("同步事项信息失败: " + e.getMessage());
        }
    }

    /**
     * 将任务数据保存到数据库
     * @param response 响应数据
     */
    private void saveTasksToDatabase(String response) throws Exception {
        ObjectMapper objectMapper = new ObjectMapper();
        JsonNode rootNode = objectMapper.readTree(response);
        
        // 获取任务列表
        JsonNode dataNode = rootNode.get("data");
        JsonNode listNode = dataNode.get("list");
        
        List<Task> tasks = new ArrayList<>();
        
        // 遍历任务列表
        for (JsonNode taskNode : listNode) {
            Task task = new Task();
            
            // 基本信息
            task.setCode(taskNode.get("code").asInt());
            task.setType(taskNode.get("type").asText());
            task.setName(taskNode.get("name").asText());
            task.setParentCode(taskNode.get("parentCode").asInt());
            
            // 描述
            try {
                if (!taskNode.get("description").isNull()) {
                    if (taskNode.get("description").isTextual()) {
                        task.setDescription(taskNode.get("description").asText());
                    } else {
                        // 如果不是文本类型，设置为null
                        task.setDescription(null);
                    }
                } else {
                    task.setDescription(null);
                }
            } catch (Exception e) {
                // 捕获任何解析错误，确保程序继续执行
                task.setDescription(null);
            }
            
            task.setHasDescription(taskNode.get("hasDescription").asBoolean());
            task.setPriority(taskNode.get("priority").asInt());
            
            // 日期
            if (!taskNode.get("startDate").isNull()) {
                task.setStartDate(taskNode.get("startDate").asLong());
            }
            if (!taskNode.get("dueDate").isNull()) {
                task.setDueDate(taskNode.get("dueDate").asLong());
            }
            
            // 状态信息
            JsonNode statusNode = taskNode.get("issueStatus");
            if (!statusNode.isNull()) {
                task.setStatusId(statusNode.get("id").asInt());
                task.setStatusType(statusNode.get("type").asText());
                task.setStatusName(statusNode.get("name").asText());
            }
            
            // 处理人信息
            JsonNode assigneeNode = taskNode.get("assignee");
            if (!assigneeNode.isNull()) {
                task.setAssigneeId(assigneeNode.get("id").asInt());
                task.setAssigneeName(assigneeNode.get("name").asText());
                task.setAssigneeEmail(assigneeNode.get("email").asText());
            }
            
            // 创建人信息
            JsonNode creatorNode = taskNode.get("creator");
            if (!creatorNode.isNull()) {
                task.setCreatorId(creatorNode.get("id").asInt());
                task.setCreatorName(creatorNode.get("name").asText());
                task.setCreatorEmail(creatorNode.get("email").asText());
            }
            
            // 项目信息
            JsonNode projectNode = taskNode.get("project");
            if (!projectNode.isNull()) {
                task.setProjectId(projectNode.get("id").asInt());
                task.setProjectName(projectNode.get("name").asText());
                task.setProjectDisplayName(projectNode.get("display_name").asText());
            }
            
            // 时间信息
            task.setCreatedAt(taskNode.get("createdAt").asLong());
            task.setUpdatedAt(taskNode.get("updatedAt").asLong());
            
            // 其他信息
            task.setChildCount(taskNode.get("childCount").asInt());
            task.setChildCompletedCount(taskNode.get("childCompletedCount").asInt());
            task.setHasIssueReward(taskNode.get("hasIssueReward").asBoolean());
            task.setIssueRewardAmount(taskNode.get("issueRewardAmount").asInt());
            task.setPath(taskNode.get("path").asText());
            
            // 新添加的字段
            task.setIsComplementaryIssue(taskNode.get("isComplementaryIssue").asBoolean());
            task.setWorkingHours(taskNode.get("workingHours").asDouble());
            task.setRecordedHours(taskNode.get("recordedHours").asDouble());
            if (!taskNode.get("remainingHours").isNull()) {
                task.setRemainingHours(taskNode.get("remainingHours").asDouble());
            }
            
            tasks.add(task);
        }
        
        // 保存任务到数据库
        taskService.saveTasks(tasks);
    }
}
