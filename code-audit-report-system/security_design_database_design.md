# 安全设计数据库表结构设计

## 1. 分类表 (security_design_category)

| 字段名 | 数据类型 | 约束 | 描述 |
|-------|---------|------|------|
| id | INT | PRIMARY KEY, AUTO_INCREMENT | 分类ID |
| name | VARCHAR(255) | NOT NULL | 分类名称 |
| level | INT | NOT NULL | 分类级别（1：一级分类，2：二级分类） |
| parent_id | INT | FOREIGN KEY | 父分类ID（一级分类为NULL） |
| created_at | DATETIME | NOT NULL | 创建时间 |
| updated_at | DATETIME | NOT NULL | 更新时间 |

## 2. 安全设计表 (security_design)

| 字段名 | 数据类型 | 约束 | 描述 |
|-------|---------|------|------|
| id | INT | PRIMARY KEY, AUTO_INCREMENT | 安全设计ID |
| name | VARCHAR(255) | NOT NULL | 名称 |
| first_category_id | INT | NOT NULL, FOREIGN KEY | 一级分类ID |
| second_category_id | INT | NOT NULL, FOREIGN KEY | 二级分类ID |
| requirement_description | TEXT | NOT NULL | 需求描述 |
| scenario_description | TEXT | NOT NULL | 场景描述 |
| design_solution | TEXT | NOT NULL | 设计方案 |
| test_solution | TEXT | NOT NULL | 测试方案 |
| test_type | VARCHAR(255) | NOT NULL | 测试类型 |
| created_at | DATETIME | NOT NULL | 创建时间 |
| updated_at | DATETIME | NOT NULL | 更新时间 |

## 3. 关系说明

1. 分类表支持两级分类结构，通过parent_id字段建立层级关系
2. 安全设计表通过first_category_id和second_category_id字段关联到分类表的具体分类
3. 所有表都包含创建时间和更新时间字段，用于跟踪数据变更

## 4. 索引设计

- 分类表：在name和level字段上创建联合索引，提高分类查询效率
- 安全设计表：在first_category_id和second_category_id字段上创建索引，优化分类过滤查询

## 5. 数据迁移策略

1. 先导入所有一级分类数据
2. 再导入二级分类数据，并关联到对应的一级分类
3. 最后导入安全设计数据，关联到对应的一、二级分类

## 6. 数据验证规则

1. 分类名称在同一级别内必须唯一
2. 安全设计名称必须唯一
3. 所有必填字段（NOT NULL）必须有有效值
4. 测试类型可以是多个值，使用逗号分隔