package com.acme.mall.order;

import com.acme.mall.common.ApiResponse;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * 订单导出（新版批量通道，面向财务月结任务）。
 */
@RestController
@RequestMapping("/api/v2/orders")
public class OrderExportControllerV2 {

    private final OrderExportService orderExportService;

    public OrderExportControllerV2(OrderExportService orderExportService) {
        this.orderExportService = orderExportService;
    }

    /**
     * 批量导出。
     */
    @GetMapping("/export/batch")
    public ApiResponse<List<OrderMain>> exportBatch(@RequestParam(defaultValue = "1") int page,
                                                    @RequestParam(defaultValue = "500") int size) {
        return ApiResponse.ok(orderExportService.streamAll(page, size));
    }

    /**
     * 导出进度概览。
     */
    @GetMapping("/export/progress")
    public ApiResponse<Long> progress() {
        return ApiResponse.ok(orderExportService.countAll());
    }
}
