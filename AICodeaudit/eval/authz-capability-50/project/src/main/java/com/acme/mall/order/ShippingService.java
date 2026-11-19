package com.acme.mall.order;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import com.acme.mall.member.AddressMapper;
import com.acme.mall.member.ReceiverAddress;
import org.springframework.stereotype.Service;

/**
 * 订单发货信息维护。
 */
@Service
public class ShippingService {

    private final OrderMapper orderMapper;
    private final AddressMapper addressMapper;

    public ShippingService(OrderMapper orderMapper, AddressMapper addressMapper) {
        this.orderMapper = orderMapper;
        this.addressMapper = addressMapper;
    }

    /**
     * 修改订单收货信息：校验订单归属后，按地址编号刷新收货快照。
     */
    public void updateAddress(Long uid, String orderNo, Long addressId) {
        OrderMain order = orderMapper.findByOrderNo(orderNo);
        if (order == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "订单不存在");
        }
        if (!order.getUid().equals(uid)) {
            throw new BizException(ErrorCode.NO_ACCESS, "仅可修改本人订单的收货信息");
        }
        ReceiverAddress address = addressMapper.findById(addressId);
        if (address == null) {
            throw new BizException(ErrorCode.PARAM_INVALID, "地址不存在");
        }
        orderMapper.updateAddressSnapshot(orderNo, address.getReceiver(), address.getPhone(),
                address.getProvince() + address.getCity() + address.getDistrict() + address.getDetail());
    }

    /**
     * 配送轨迹占位。
     */
    public String trace(String orderNo) {
        OrderMain order = orderMapper.findByOrderNo(orderNo);
        if (order == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "订单不存在");
        }
        return "SIGN-" + order.getOrderNo();
    }
}
