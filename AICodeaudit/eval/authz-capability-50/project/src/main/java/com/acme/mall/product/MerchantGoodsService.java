package com.acme.mall.product;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import org.springframework.stereotype.Service;

import java.util.List;

/**
 * 商家工作台商品管理。
 */
@Service
public class MerchantGoodsService {

    private final ProductMapper productMapper;
    private final ShopMapper shopMapper;

    public MerchantGoodsService(ProductMapper productMapper, ShopMapper shopMapper) {
        this.productMapper = productMapper;
        this.shopMapper = shopMapper;
    }

    /**
     * 商品列表：支持按店铺定位与关键字检索。
     */
    public List<Product> list(Long fallbackShopId, Long requestedShopId, String keyword) {
        Long shopId = requestedShopId != null ? requestedShopId : fallbackShopId;
        if (keyword != null && !keyword.isEmpty()) {
            return productMapper.searchByShop(shopId, keyword);
        }
        return productMapper.listByShop(shopId);
    }

    /**
     * 导出本店商品清单。
     */
    public List<Product> export(Long shopId) {
        return productMapper.listByShop(shopId);
    }

    /**
     * 调整本店商品价格。
     */
    public void changePrice(Long operatorShopId, Long productId, long priceCents) {
        if (priceCents <= 0) {
            throw new BizException(ErrorCode.PARAM_INVALID, "价格必须大于零");
        }
        Product product = productMapper.findById(productId);
        if (product == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "商品不存在");
        }
        if (!product.getShopId().equals(operatorShopId)) {
            throw new BizException(ErrorCode.NO_ACCESS, "仅可操作本店商品");
        }
        productMapper.updatePrice(productId, priceCents);
    }

    /**
     * 新建商品草稿：需要提交审核。
     */
    public Long createDraft(Long shopId, String title, String category, long priceCents, long costCents, String description) {
        Product product = new Product();
        product.setShopId(shopId);
        product.setTitle(title);
        product.setCategory(category);
        product.setStatus(0);
        product.setPriceCents(priceCents);
        product.setCostCents(costCents);
        product.setDescription(description);
        productMapper.insert(product);
        return product.getId();
    }

    /**
     * 本店商品上下架。
     */
    public void toggleShelf(Long shopId, Long productId, int status) {
        int updated = productMapper.updateStatusByShop(productId, shopId, status);
        if (updated == 0) {
            throw new BizException(ErrorCode.NO_ACCESS, "仅可操作本店商品");
        }
    }

    /**
     * 校验店铺归属。
     */
    public void ensureShopOwner(Long shopId, Long uid) {
        if (shopMapper.existsOwned(shopId, uid) == 0) {
            throw new BizException(ErrorCode.NO_ACCESS, "非本店管理人员");
        }
    }
}
