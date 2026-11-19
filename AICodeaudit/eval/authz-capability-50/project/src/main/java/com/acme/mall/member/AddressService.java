package com.acme.mall.member;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import org.springframework.stereotype.Service;

import java.util.List;

/**
 * 收货地址维护。
 */
@Service
public class AddressService {

    private final AddressMapper addressMapper;

    public AddressService(AddressMapper addressMapper) {
        this.addressMapper = addressMapper;
    }

    public List<ReceiverAddress> list(Long uid) {
        return addressMapper.findByUid(uid);
    }

    /**
     * 新增地址：表单仅开放收件人、电话与地区字段。
     */
    public void add(Long uid, String receiver, String phone, String province,
                    String city, String district, String detail) {
        ReceiverAddress address = new ReceiverAddress();
        address.setUid(uid);
        address.setReceiver(receiver);
        address.setPhone(phone);
        address.setProvince(province);
        address.setCity(city);
        address.setDistrict(district);
        address.setDetail(detail);
        address.setIsDefault(0);
        addressMapper.insert(address);
    }

    /**
     * 编辑地址：先校验归属再更新。
     */
    public void update(Long uid, ReceiverAddress form) {
        ReceiverAddress existing = addressMapper.findById(form.getId());
        if (existing == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "地址不存在");
        }
        if (!existing.getUid().equals(uid)) {
            throw new BizException(ErrorCode.NO_ACCESS, "不能修改他人的地址");
        }
        ReceiverAddress merged = new ReceiverAddress();
        merged.setId(form.getId());
        merged.setReceiver(form.getReceiver());
        merged.setPhone(form.getPhone());
        merged.setProvince(form.getProvince());
        merged.setCity(form.getCity());
        merged.setDistrict(form.getDistrict());
        merged.setDetail(form.getDetail());
        addressMapper.update(merged);
    }

    /**
     * 删除地址。
     */
    public void remove(Long addressId) {
        addressMapper.deleteById(addressId);
    }

    /**
     * 设为默认地址。
     */
    public void setDefault(Long uid, Long addressId) {
        ReceiverAddress existing = addressMapper.findById(addressId);
        if (existing == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "地址不存在");
        }
        if (!existing.getUid().equals(uid)) {
            throw new BizException(ErrorCode.NO_ACCESS, "不能操作他人的地址");
        }
        addressMapper.clearDefault(uid);
        addressMapper.markDefault(addressId, uid);
    }
}
