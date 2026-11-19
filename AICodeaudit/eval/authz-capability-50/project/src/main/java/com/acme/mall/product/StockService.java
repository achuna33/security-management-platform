package com.acme.mall.product;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * 商品库存：查询、补货、校正、预留冻结。
 */
@Service
public class StockService {

    private static final Logger log = LoggerFactory.getLogger(StockService.class);

    private final StockMapper stockMapper;
    private final ProductMapper productMapper;

    public StockService(StockMapper stockMapper, ProductMapper productMapper) {
        this.stockMapper = stockMapper;
        this.productMapper = productMapper;
    }

    /**
     * 查看库存：商家仅可查看本店商品。
     */
    public ProductStock view(Long operatorShopId, boolean opsStaff, Long productId) {
        Product product = productMapper.findById(productId);
        if (product == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "商品不存在");
        }
        if (!opsStaff && !product.getShopId().equals(operatorShopId)) {
            throw new BizException(ErrorCode.NO_ACCESS, "仅可查看本店商品库存");
        }
        ProductStock stock = stockMapper.findByProductId(productId);
        if (stock == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "库存记录不存在");
        }
        return stock;
    }

    /**
     * 商家补货：按库存版本号做条件更新，版本冲突时提示重试。
     */
    public void replenish(Long operatorShopId, Long productId, int delta) {
        if (delta <= 0) {
            throw new BizException(ErrorCode.PARAM_INVALID, "补货数量必须大于零");
        }
        Product product = productMapper.findById(productId);
        if (product == null || !product.getShopId().equals(operatorShopId)) {
            throw new BizException(ErrorCode.NO_ACCESS, "仅可操作本店商品");
        }
        ProductStock stock = stockMapper.findByProductId(productId);
        if (stock == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "库存记录不存在");
        }
        int updated = stockMapper.replenishCas(productId, delta, stock.getVersion());
        if (updated == 0) {
            throw new BizException(ErrorCode.CONFLICT, "库存版本已变化，请刷新后重试");
        }
        log.info("stock replenished, productId={}, delta={}", productId, delta);
    }

    /**
     * 运营侧库存校正。
     */
    public void correct(Long productId, int qty) {
        if (qty < 0) {
            throw new BizException(ErrorCode.PARAM_INVALID, "库存不能为负数");
        }
        stockMapper.correctQty(productId, qty);
    }

    /**
     * 预留冻结（大促备货锁定）。
     */
    public void freeze(Long productId, int qty) {
        if (qty <= 0) {
            throw new BizException(ErrorCode.PARAM_INVALID, "冻结数量必须大于零");
        }
        int updated = stockMapper.freeze(productId, qty);
        if (updated == 0) {
            throw new BizException(ErrorCode.CONFLICT, "可用库存不足，无法冻结");
        }
    }
}
