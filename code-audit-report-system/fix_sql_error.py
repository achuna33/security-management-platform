#!/usr/bin/env python3
"""修复SQL文件中的语法错误"""

input_file = '/Users/ayahaoe/Documents/trae_projects/vulnerability-management-platform/vulnerability-management-platform-mysql5.sql'

with open(input_file, 'r', encoding='utf-8') as f:
    content = f.read()

# 修复requirement_reviews表中review_status字段的错误
# 原始错误: `review_status` varchar(50) COLLATE utf8_general_ci NOT NULL DEFAULT 'in_progress', completed已完成',
# 应该为: `review_status` varchar(50) COLLATE utf8_general_ci NOT NULL DEFAULT 'in_progress',
old_line = "`review_status` varchar(50) COLLATE utf8_general_ci NOT NULL DEFAULT 'in_progress', completed已完成',"
new_line = "`review_status` varchar(50) COLLATE utf8_general_ci NOT NULL DEFAULT 'in_progress',"

content = content.replace(old_line, new_line)

with open(input_file, 'w', encoding='utf-8') as f:
    f.write(content)

print("修复完成！")
