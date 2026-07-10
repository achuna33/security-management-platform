package com.audit.controller;

import com.audit.dto.PeriodStatisticsDto;
import com.audit.model.User;
import com.audit.service.PeriodStatisticsService;
import com.audit.util.SecurityUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/statistics")
@CrossOrigin(origins = "*")
public class PeriodStatisticsController {

    private static final Logger logger = LoggerFactory.getLogger(PeriodStatisticsController.class);

    @Autowired
    private PeriodStatisticsService periodStatisticsService;

    /**
     * 按时间段统计新增漏洞与新增需求评审
     */
    @GetMapping("/period")
    public ResponseEntity<Object> getPeriodStatistics(
            @RequestParam String startDate,
            @RequestParam String endDate) {
        try {
            User user = SecurityUtils.getCurrentUser();
            PeriodStatisticsDto statistics = periodStatisticsService.getPeriodStatistics(user, startDate, endDate);
            return ResponseEntity.ok(statistics);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(e.getMessage());
        } catch (Exception e) {
            logger.error("Failed to load period statistics: {}", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("统计加载失败");
        }
    }
}
