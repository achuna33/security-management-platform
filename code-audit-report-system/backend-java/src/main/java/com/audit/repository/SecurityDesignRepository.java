package com.audit.repository;

import com.audit.model.SecurityDesign;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import java.util.List;

@Repository
public interface SecurityDesignRepository extends JpaRepository<SecurityDesign, Long> {
    // 根据一级分类查询
    List<SecurityDesign> findByFirstCategory(String firstCategory);
    
    // 根据二级分类查询
    List<SecurityDesign> findBySecondCategory(String secondCategory);
    
    // 根据一级分类和二级分类查询
    List<SecurityDesign> findByFirstCategoryAndSecondCategory(String firstCategory, String secondCategory);
    
    // 根据多个二级分类查询
    List<SecurityDesign> findBySecondCategoryIn(List<String> secondCategories);
}