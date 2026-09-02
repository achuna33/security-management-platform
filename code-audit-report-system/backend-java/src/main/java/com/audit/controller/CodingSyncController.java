package com.audit.controller;

import com.audit.service.CodingSyncService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/system/codingSync")
@CrossOrigin(origins = "*")
@PreAuthorize("hasRole('SUPER_ADMIN')")
public class CodingSyncController {
    private static final Logger logger = LoggerFactory.getLogger(CodingSyncController.class);
    @Autowired
    private CodingSyncService codingSyncService;

    /**
     * 同步Coding平台任务数据
     * @param taskType 任务类型，默认为MISSION
     * @return 同步结果
     */
    @GetMapping("/syncTasks")
    public ResponseEntity<String> syncTasks(@RequestParam(value = "taskType", defaultValue = "MISSION") String taskType) {
        logger.info("接收到同步Coding平台任务数据请求，任务类型: {}", taskType);
        try {
            String result = codingSyncService.syncTasks(taskType);
            logger.info("同步操作完成，结果: {}", result);
            return new ResponseEntity<>(result, HttpStatus.OK);
        } catch (Exception e) {
            logger.error("同步操作失败", e);
            return new ResponseEntity<>("同步失败: " + e.getMessage(), HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }
    
    /**
     * 测试Coding平台登录
     * @return 登录结果
     */
    @GetMapping("/testLogin")
    public ResponseEntity<String> testLogin() {
        logger.info("接收到测试Coding平台登录请求");
        try {
            codingSyncService.getLogin();
            logger.info("测试登录操作完成");
            return new ResponseEntity<>("测试登录完成", HttpStatus.OK);
        } catch (Exception e) {
            logger.error("测试登录失败", e);
            return new ResponseEntity<>("测试登录失败: " + e.getMessage(), HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }
}
