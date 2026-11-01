package com.benchmark.batchorder;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import java.util.List;

@RestController
@RequestMapping("/orders")
public class BatchOrderController {

    private final BatchOrderService batchOrderService;

    public BatchOrderController(BatchOrderService batchOrderService) {
        this.batchOrderService = batchOrderService;
    }

    @PostMapping("/batch-view")
    public List<String> batchView(@RequestBody List<Long> orderIds) {
        // 客户端提供 ID 列表——service 按列表直查，不按当前用户过滤
        return batchOrderService.loadOrders(orderIds);
    }
}
