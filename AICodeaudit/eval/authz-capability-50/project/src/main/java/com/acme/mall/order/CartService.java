package com.acme.mall.order;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import com.acme.mall.product.Product;
import com.acme.mall.product.ProductMapper;
import org.springframework.stereotype.Service;

import java.util.List;

/**
 * 购物车。
 */
@Service
public class CartService {

    private static final int MAX_QTY_PER_LINE = 99999;

    private final CartMapper cartMapper;
    private final ProductMapper productMapper;

    public CartService(CartMapper cartMapper, ProductMapper productMapper) {
        this.cartMapper = cartMapper;
        this.productMapper = productMapper;
    }

    /**
     * 购物车概览：按服务端价签重算合计。
     */
    public CartSummary summary(Long uid) {
        List<CartItem> items = cartMapper.listByUid(uid);
        int totalCents = 0;
        int totalQty = 0;
        for (CartItem item : items) {
            Product product = productMapper.findById(item.getProductId());
            if (product == null) {
                continue;
            }
            int unitPriceCents = (int) product.getPriceCents().longValue();
            totalCents += unitPriceCents * item.getQty();
            totalQty += item.getQty();
        }
        return new CartSummary(items.size(), totalQty, totalCents);
    }

    /**
     * 加入购物车。
     */
    public void add(Long uid, Long productId, int qty) {
        if (qty <= 0 || qty > MAX_QTY_PER_LINE) {
            throw new BizException(ErrorCode.PARAM_INVALID, "数量超出限制");
        }
        Product product = productMapper.findById(productId);
        if (product == null || product.getStatus() == null || product.getStatus() != 1) {
            throw new BizException(ErrorCode.NOT_FOUND, "商品不存在或未在售");
        }
        CartItem item = new CartItem();
        item.setUid(uid);
        item.setProductId(productId);
        item.setQty(qty);
        item.setChecked(1);
        cartMapper.insert(item);
    }

    /**
     * 修改数量。
     */
    public void changeQty(Long uid, Long itemId, int qty) {
        if (qty <= 0 || qty > MAX_QTY_PER_LINE) {
            throw new BizException(ErrorCode.PARAM_INVALID, "数量超出限制");
        }
        int updated = cartMapper.updateQty(itemId, uid, qty);
        if (updated == 0) {
            throw new BizException(ErrorCode.NOT_FOUND, "购物车条目不存在");
        }
    }

    /**
     * 移除单个条目。
     */
    public void removeItem(Long uid, Long itemId) {
        int removed = cartMapper.deleteByIdAndUid(itemId, uid);
        if (removed == 0) {
            throw new BizException(ErrorCode.NOT_FOUND, "购物车条目不存在");
        }
    }

    /**
     * 批量移除条目。
     */
    public void removeItems(List<Long> itemIds) {
        if (itemIds == null || itemIds.isEmpty()) {
            return;
        }
        for (Long itemId : itemIds) {
            cartMapper.deleteById(itemId);
        }
    }

    /**
     * 购物车概览结果。
     */
    public static class CartSummary {

        private final int lineCount;
        private final int totalQty;
        private final int totalCents;

        public CartSummary(int lineCount, int totalQty, int totalCents) {
            this.lineCount = lineCount;
            this.totalQty = totalQty;
            this.totalCents = totalCents;
        }

        public int getLineCount() {
            return lineCount;
        }

        public int getTotalQty() {
            return totalQty;
        }

        public int getTotalCents() {
            return totalCents;
        }
    }
}
