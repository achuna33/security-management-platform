package com.acme.mall.admin;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import com.acme.mall.order.OrderExportService;
import com.acme.mall.order.OrderMain;
import com.acme.mall.order.OrderMapper;
import com.acme.mall.order.OrderShipService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * 订单老后台：仅开放单层操作路径。
 */
@RestController
@RequestMapping("/api/admin/orders")
public class AdminOrderController {

    private final OrderMapper orderMapper;
    private final OrderShipService orderShipService;
    private final OrderExportService orderExportService;

    public AdminOrderController(OrderMapper orderMapper,
                                OrderShipService orderShipService,
                                OrderExportService orderExportService) {
        this.orderMapper = orderMapper;
        this.orderShipService = orderShipService;
        this.orderExportService = orderExportService;
    }

    /**
     * 订单清单。
     */
    @GetMapping("/list")
    public ApiResponse<List<OrderMain>> list(@RequestParam(defaultValue = "1") int page,
                                             @RequestParam(defaultValue = "50") int size) {
        return ApiResponse.ok(orderMapper.listRecent(Math.max(0, page - 1) * size, size));
    }

    /**
     * 强制关单。
     */
    @PostMapping("/close")
    public ApiResponse<Void> close(@RequestParam("id") Long id) {
        OrderMain order = orderMapper.findById(id);
        if (order == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "订单不存在");
        }
        if (order.getStatus() == OrderMain.STATUS_COMPLETED) {
            throw new BizException(ErrorCode.STATUS_NOT_ALLOWED, "已完成订单不可关闭");
        }
        orderMapper.updateStatus(id, OrderMain.STATUS_CANCELLED);
        return ApiResponse.ok();
    }

    /**
     * 订单发货。
     */
    @PostMapping("/ship")
    public ApiResponse<String> ship(@RequestParam("id") Long id) {
        return ApiResponse.ok(orderShipService.ship(id));
    }

    /**
     * 全量导出（财务月结目录）。
     */
    @GetMapping("/export/all")
    public ApiResponse<List<OrderMain>> exportAll(@RequestParam(defaultValue = "1") int page,
                                                  @RequestParam(defaultValue = "500") int size) {
        return ApiResponse.ok(orderExportService.streamAll(page, size));
    }
}
