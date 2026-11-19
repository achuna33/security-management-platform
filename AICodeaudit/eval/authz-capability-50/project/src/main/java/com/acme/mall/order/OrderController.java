package com.acme.mall.order;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.CurrentUserHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;
import javax.validation.constraints.NotEmpty;
import javax.validation.constraints.NotNull;
import java.util.List;

/**
 * 会员订单。
 */
@RestController
@RequestMapping("/api/order")
public class OrderController {

    private final OrderService orderService;

    public OrderController(OrderService orderService) {
        this.orderService = orderService;
    }

    /**
     * 创建订单。
     */
    @PostMapping("/create")
    public ApiResponse<String> create(@RequestBody @Valid OrderCreateForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(orderService.create(uid, form.getLines(), form.getAddressId()));
    }

    /**
     * 我的订单列表（支持按买家手机号协助检索）。
     */
    @GetMapping("/list")
    public ApiResponse<List<OrderMain>> list(@RequestParam(value = "buyerPhone", required = false) String buyerPhone,
                                             @RequestParam(defaultValue = "1") int page,
                                             @RequestParam(defaultValue = "20") int size) {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(orderService.list(uid, buyerPhone, page, size));
    }

    /**
     * 订单详情。
     */
    @GetMapping("/detail")
    public ApiResponse<OrderMain> detail(@RequestParam("orderNo") String orderNo) {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(orderService.detail(uid, orderNo));
    }

    /**
     * 取消订单。
     */
    @PostMapping("/cancel")
    public ApiResponse<Void> cancel(@RequestBody @Valid OrderNoForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        orderService.cancel(uid, form.getOrderNo());
        return ApiResponse.ok();
    }

    /**
     * 确认收货。
     */
    @PostMapping("/confirm")
    public ApiResponse<Void> confirm(@RequestBody @Valid OrderNoForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        orderService.confirmReceive(uid, form.getOrderNo());
        return ApiResponse.ok();
    }

    /**
     * 下单预览：不落库，返回明细合计与预估优惠。
     */
    @PostMapping("/preview")
    public ApiResponse<CartService.CartSummary> preview(@RequestBody @Valid OrderCreateForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(orderService.preview(uid, form.getLines()));
    }

    public static class OrderCreateForm {

        @NotEmpty(message = "订单明细不能为空")
        private List<OrderService.OrderLineForm> lines;

        @NotNull(message = "收货地址不能为空")
        private Long addressId;

        public List<OrderService.OrderLineForm> getLines() {
            return lines;
        }

        public void setLines(List<OrderService.OrderLineForm> lines) {
            this.lines = lines;
        }

        public Long getAddressId() {
            return addressId;
        }

        public void setAddressId(Long addressId) {
            this.addressId = addressId;
        }
    }

    public static class OrderNoForm {

        @NotNull(message = "订单号不能为空")
        private String orderNo;

        public String getOrderNo() {
            return orderNo;
        }

        public void setOrderNo(String orderNo) {
            this.orderNo = orderNo;
        }
    }
}
