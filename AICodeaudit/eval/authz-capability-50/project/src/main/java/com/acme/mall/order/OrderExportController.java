package com.acme.mall.order;

import com.acme.mall.auth.RoleGate;
import com.acme.mall.common.ApiResponse;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * 订单导出（老版财务对接，保留存量客户端）。
 */
@RestController
@RequestMapping("/api/v1/orders")
public class OrderExportController {

    private final OrderExportService orderExportService;

    public OrderExportController(OrderExportService orderExportService) {
        this.orderExportService = orderExportService;
    }

    /**
     * 全量订单导出：管理员执行。
     */
    @GetMapping("/export")
    @RoleGate({"ADMIN"})
    public ApiResponse<List<OrderMain>> export(@RequestParam(defaultValue = "1") int page,
                                               @RequestParam(defaultValue = "200") int size) {
        return ApiResponse.ok(orderExportService.streamAll(page, size));
    }
}
