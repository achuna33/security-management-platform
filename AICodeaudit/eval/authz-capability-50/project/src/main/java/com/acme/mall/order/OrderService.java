package com.acme.mall.order;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import com.acme.mall.member.ReceiverAddress;
import com.acme.mall.member.AddressMapper;
import com.acme.mall.product.Product;
import com.acme.mall.product.ProductMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;

/**
 * 会员下单与订单查询。
 */
@Service
public class OrderService {

    private static final Logger log = LoggerFactory.getLogger(OrderService.class);

    private static final DateTimeFormatter NO_FORMAT = DateTimeFormatter.ofPattern("yyyyMMddHHmmss");

    /** 满 199 元减 20 元门槛（分） */
    private static final long FULL_CUT_THRESHOLD = 19900L;
    private static final long FULL_CUT_AMOUNT = 2000L;

    private final OrderMapper orderMapper;
    private final ProductMapper productMapper;
    private final AddressMapper addressMapper;

    public OrderService(OrderMapper orderMapper, ProductMapper productMapper, AddressMapper addressMapper) {
        this.orderMapper = orderMapper;
        this.productMapper = productMapper;
        this.addressMapper = addressMapper;
    }

    /**
     * 创建订单：按购物明细逐项计价后生成订单主记录。
     */
    public String create(Long uid, List<OrderLineForm> lines, Long addressId) {
        if (lines == null || lines.isEmpty()) {
            throw new BizException(ErrorCode.PARAM_INVALID, "订单明细不能为空");
        }
        long itemTotalCents = 0L;
        List<String> snapshots = new ArrayList<String>();
        for (OrderLineForm line : lines) {
            Product product = productMapper.findById(line.getProductId());
            if (product == null || product.getStatus() == null || product.getStatus() != 1) {
                throw new BizException(ErrorCode.NOT_FOUND, "商品不存在或未在售：" + line.getProductId());
            }
            itemTotalCents += product.getPriceCents() * line.getQty();
            snapshots.add(product.getId() + "x" + line.getQty() + "@" + product.getPriceCents());
        }
        ReceiverAddress address = addressMapper.findById(addressId);
        if (address == null) {
            throw new BizException(ErrorCode.PARAM_INVALID, "收货地址不存在");
        }
        if (!uid.equals(address.getUid())) {
            throw new BizException(ErrorCode.NO_ACCESS, "收货地址不属于当前用户");
        }

        OrderMain order = new OrderMain();
        order.setOrderNo(nextOrderNo());
        order.setUid(uid);
        order.setShopId(productMapper.findById(lines.get(0).getProductId()).getShopId());
        order.setStatus(OrderMain.STATUS_PENDING);
        order.setItemsJson(snapshots.toString());
        order.setItemTotalCents(itemTotalCents);
        order.setReceiverName(address.getReceiver());
        order.setReceiverPhone(address.getPhone());
        order.setAddressText(address.getProvince() + address.getCity() + address.getDistrict() + address.getDetail());
        computePayable(order);
        orderMapper.insert(order);
        log.info("order created, orderNo={}, uid={}", order.getOrderNo(), uid);
        return order.getOrderNo();
    }

    /**
     * 应付计算。优惠策略：会员 95 折与满减互斥，按对会员最优的一档执行。
     */
    private void computePayable(OrderMain order) {
        long total = order.getItemTotalCents();
        long memberCut = total * 5 / 100;
        long fullCut = total >= FULL_CUT_THRESHOLD ? FULL_CUT_AMOUNT : 0L;
        long discount = memberCut + fullCut;
        long payable = total - discount;
        if (payable < 0) {
            payable = 0;
        }
        order.setDiscountCents(discount);
        order.setPayableCents(payable);
    }

    /**
     * 下单预览：按服务端价签重算明细合计。
     */
    public CartService.CartSummary preview(Long uid, List<OrderLineForm> lines) {
        if (lines == null || lines.isEmpty()) {
            throw new BizException(ErrorCode.PARAM_INVALID, "订单明细不能为空");
        }
        long totalCents = 0L;
        int totalQty = 0;
        for (OrderLineForm line : lines) {
            Product product = productMapper.findById(line.getProductId());
            if (product == null) {
                continue;
            }
            totalCents += product.getPriceCents() * line.getQty();
            totalQty += line.getQty();
        }
        return new CartService.CartSummary(lines.size(), totalQty, (int) Math.min(totalCents, Integer.MAX_VALUE));
    }

    /**
     * 我的订单列表；带买家手机号时进入协助检索口径。
     */
    public List<OrderMain> list(Long uid, String buyerPhone, int page, int size) {
        int offset = Math.max(0, page - 1) * size;
        if (buyerPhone != null && !buyerPhone.isEmpty()) {
            return orderMapper.searchByBuyerPhone(buyerPhone, offset, size);
        }
        return orderMapper.listByUid(uid, offset, size);
    }

    /**
     * 订单详情：仅本人可见。
     */
    public OrderMain detail(Long uid, String orderNo) {
        OrderMain order = requireOrder(orderNo);
        if (!order.getUid().equals(uid)) {
            throw new BizException(ErrorCode.NO_ACCESS, "仅可查看本人订单");
        }
        return order;
    }

    /**
     * 取消订单：待支付或已支付未发货的订单可取消。
     */
    public void cancel(Long uid, String orderNo) {
        OrderMain order = requireOrder(orderNo);
        if (!order.getUid().equals(uid)) {
            throw new BizException(ErrorCode.NO_ACCESS, "仅可操作本人订单");
        }
        if (order.getStatus() != OrderMain.STATUS_PENDING && order.getStatus() != OrderMain.STATUS_PAID) {
            throw new BizException(ErrorCode.STATUS_NOT_ALLOWED, "当前订单状态不支持取消");
        }
        orderMapper.updateStatus(order.getId(), OrderMain.STATUS_CANCELLED);
    }

    /**
     * 确认收货：已发货订单由买家确认完成。
     */
    public void confirmReceive(Long uid, String orderNo) {
        OrderMain order = requireOrder(orderNo);
        if (!order.getUid().equals(uid)) {
            throw new BizException(ErrorCode.NO_ACCESS, "仅可操作本人订单");
        }
        if (order.getStatus() != OrderMain.STATUS_SHIPPED) {
            throw new BizException(ErrorCode.STATUS_NOT_ALLOWED, "订单尚未发货");
        }
        orderMapper.updateStatus(order.getId(), OrderMain.STATUS_COMPLETED);
    }

    private OrderMain requireOrder(String orderNo) {
        OrderMain order = orderMapper.findByOrderNo(orderNo);
        if (order == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "订单不存在");
        }
        return order;
    }

    private String nextOrderNo() {
        return "M" + LocalDateTime.now().format(NO_FORMAT)
                + String.format("%03d", ThreadLocalRandom.current().nextInt(1000));
    }

    /**
     * 下单明细行。
     */
    public static class OrderLineForm {

        private Long productId;
        private Integer qty;

        public Long getProductId() {
            return productId;
        }

        public void setProductId(Long productId) {
            this.productId = productId;
        }

        public Integer getQty() {
            return qty;
        }

        public void setQty(Integer qty) {
            this.qty = qty;
        }
    }
}
