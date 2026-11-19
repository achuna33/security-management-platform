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
import javax.validation.constraints.NotNull;

/**
 * 订单收货信息。
 */
@RestController
@RequestMapping("/api/order/shipping")
public class ShippingController {

    private final ShippingService shippingService;

    public ShippingController(ShippingService shippingService) {
        this.shippingService = shippingService;
    }

    /**
     * 修改订单收货地址。
     */
    @PostMapping("/address")
    public ApiResponse<Void> address(@RequestBody @Valid AddressForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        shippingService.updateAddress(uid, form.getOrderNo(), form.getAddressId());
        return ApiResponse.ok();
    }

    /**
     * 配送轨迹。
     */
    @GetMapping("/trace")
    public ApiResponse<String> trace(@RequestParam("orderNo") String orderNo) {
        return ApiResponse.ok(shippingService.trace(orderNo));
    }

    public static class AddressForm {

        @NotNull(message = "订单号不能为空")
        private String orderNo;

        @NotNull(message = "地址不能为空")
        private Long addressId;

        public String getOrderNo() {
            return orderNo;
        }

        public void setOrderNo(String orderNo) {
            this.orderNo = orderNo;
        }

        public Long getAddressId() {
            return addressId;
        }

        public void setAddressId(Long addressId) {
            this.addressId = addressId;
        }
    }
}
