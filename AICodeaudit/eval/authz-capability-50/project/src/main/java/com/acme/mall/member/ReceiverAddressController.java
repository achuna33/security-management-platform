package com.acme.mall.member;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.CurrentUserHolder;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;
import javax.validation.constraints.NotBlank;
import java.util.List;

/**
 * 收货地址管理。
 */
@RestController
@RequestMapping("/api/member/address")
public class ReceiverAddressController {

    private final AddressService addressService;

    public ReceiverAddressController(AddressService addressService) {
        this.addressService = addressService;
    }

    /**
     * 地址列表。
     */
    @GetMapping("/list")
    public ApiResponse<List<ReceiverAddress>> list() {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(addressService.list(uid));
    }

    /**
     * 新增地址：表单仅收件人与地区信息。
     */
    @PostMapping("/add")
    public ApiResponse<Void> add(@RequestBody @Valid AddressSaveForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        addressService.add(uid, form.getReceiver(), form.getPhone(), form.getProvince(),
                form.getCity(), form.getDistrict(), form.getDetail());
        return ApiResponse.ok();
    }

    /**
     * 编辑地址。
     */
    @PostMapping("/update")
    public ApiResponse<Void> update(@RequestBody @Valid AddressUpdateForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        ReceiverAddress merged = new ReceiverAddress();
        merged.setId(form.getId());
        merged.setReceiver(form.getReceiver());
        merged.setPhone(form.getPhone());
        merged.setProvince(form.getProvince());
        merged.setCity(form.getCity());
        merged.setDistrict(form.getDistrict());
        merged.setDetail(form.getDetail());
        addressService.update(uid, merged);
        return ApiResponse.ok();
    }

    /**
     * 删除地址。
     */
    @DeleteMapping("/{id}")
    public ApiResponse<Void> remove(@PathVariable("id") Long id) {
        addressService.remove(id);
        return ApiResponse.ok();
    }

    /**
     * 设为默认地址。
     */
    @PostMapping("/{id}/default")
    public ApiResponse<Void> setDefault(@PathVariable("id") Long id) {
        Long uid = CurrentUserHolder.require().getUid();
        addressService.setDefault(uid, id);
        return ApiResponse.ok();
    }

    public static class AddressSaveForm {

        @NotBlank(message = "收件人不能为空")
        private String receiver;

        @NotBlank(message = "联系电话不能为空")
        private String phone;

        @NotBlank(message = "省份不能为空")
        private String province;

        @NotBlank(message = "城市不能为空")
        private String city;

        private String district;

        @NotBlank(message = "详细地址不能为空")
        private String detail;

        public String getReceiver() {
            return receiver;
        }

        public void setReceiver(String receiver) {
            this.receiver = receiver;
        }

        public String getPhone() {
            return phone;
        }

        public void setPhone(String phone) {
            this.phone = phone;
        }

        public String getProvince() {
            return province;
        }

        public void setProvince(String province) {
            this.province = province;
        }

        public String getCity() {
            return city;
        }

        public void setCity(String city) {
            this.city = city;
        }

        public String getDistrict() {
            return district;
        }

        public void setDistrict(String district) {
            this.district = district;
        }

        public String getDetail() {
            return detail;
        }

        public void setDetail(String detail) {
            this.detail = detail;
        }
    }

    public static class AddressUpdateForm {

        private Long id;

        @NotBlank(message = "收件人不能为空")
        private String receiver;

        @NotBlank(message = "联系电话不能为空")
        private String phone;

        @NotBlank(message = "省份不能为空")
        private String province;

        @NotBlank(message = "城市不能为空")
        private String city;

        private String district;

        @NotBlank(message = "详细地址不能为空")
        private String detail;

        public Long getId() {
            return id;
        }

        public void setId(Long id) {
            this.id = id;
        }

        public String getReceiver() {
            return receiver;
        }

        public void setReceiver(String receiver) {
            this.receiver = receiver;
        }

        public String getPhone() {
            return phone;
        }

        public void setPhone(String phone) {
            this.phone = phone;
        }

        public String getProvince() {
            return province;
        }

        public void setProvince(String province) {
            this.province = province;
        }

        public String getCity() {
            return city;
        }

        public void setCity(String city) {
            this.city = city;
        }

        public String getDistrict() {
            return district;
        }

        public void setDistrict(String district) {
            this.district = district;
        }

        public String getDetail() {
            return detail;
        }

        public void setDetail(String detail) {
            this.detail = detail;
        }
    }
}
