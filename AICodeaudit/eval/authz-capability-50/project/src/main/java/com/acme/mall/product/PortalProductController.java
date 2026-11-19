package com.acme.mall.product;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * 商城前台商品浏览（匿名开放）。
 */
@RestController
@RequestMapping("/api/public/product")
public class PortalProductController {

    private final ProductMapper productMapper;

    public PortalProductController(ProductMapper productMapper) {
        this.productMapper = productMapper;
    }

    /**
     * 在售商品分页。
     */
    @GetMapping("/list")
    public ApiResponse<List<Product>> list(@RequestParam(value = "category", defaultValue = "all") String category,
                                           @RequestParam(defaultValue = "1") int page,
                                           @RequestParam(defaultValue = "20") int size) {
        List<Product> items = productMapper.findOnSaleByCategory(category, Math.max(0, page - 1) * size, size);
        return ApiResponse.ok(items);
    }

    /**
     * 商品详情：仅返回在售或下架商品的基础信息，草稿态不对外。
     */
    @GetMapping("/{id}")
    public ApiResponse<Product> detail(@PathVariable("id") Long id) {
        Product product = productMapper.findById(id);
        if (product == null || product.getStatus() == 0) {
            throw new BizException(ErrorCode.NOT_FOUND, "商品不存在");
        }
        product.setCostCents(null);
        return ApiResponse.ok(product);
    }
}
