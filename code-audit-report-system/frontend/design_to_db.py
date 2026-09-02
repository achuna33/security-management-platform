import xlrd
import pymysql
import sys
import datetime

# 设置中文字体支持
sys.stdout.reconfigure(encoding='utf-8')

# 数据库配置
db_config = {
    'host': 'localhost',
    'port': 3306,
    'user': 'root',
    'password': 'Tc@2025!',
    'database': 'audit-report-system',
    'charset': 'utf8mb4'
}

# Excel文件路径
excel_path = "/Users/ayahaoe/Library/Containers/com.tencent.WeWorkMac/Data/Documents/Profiles/4C443E2449CBA382FF0F1DA5D93F65E9/Caches/Files/2025-12/adc6f10d8470199fb5d2a46bb2ba875c/Security Requirements and Design.xls"

# 连接数据库
try:
    conn = pymysql.connect(**db_config)
    cursor = conn.cursor()
    print("数据库连接成功！")
    
    # 读取Excel文件
    workbook = xlrd.open_workbook(excel_path)
    sheet = workbook.sheet_by_name('Sheet1')  # 读取渗透测试工作表
    
    # 获取行数和列数
    rows = sheet.nrows
    print(f"\n工作表行数：{rows}")
    
    # 读取第一行作为列名
    header = []
    for col in range(sheet.ncols):
        cell_value = sheet.cell_value(0, col)
        header.append(cell_value)
    
    print("\nExcel列名：")
    for idx, col_name in enumerate(header, 1):
        print(f"  {idx}. {col_name}")
 
    
    # 插入数据
    inserted_count = 0
    skipped_count = 0
    Data = ""
    for row in range(1, rows):
        try:
            # 读取行数据
            row_data = []
            for col in range(sheet.ncols):
                cell_value = sheet.cell_value(row, col)
                row_data.append(cell_value if cell_value != '' else None)
            
            
            # 获取必要字段
            
            category = row_data[1]  # 类别
            subCategory = row_data[2]  # 子类别
            details = row_data[3]  # 详情
            projectType = row_data[4]  # 项目类型
            accessType = row_data[5]  # 访问类型
            clientType = row_data[6]  # 客户端类型
            applicationFunction = row_data[7]  # 应用功能
            securityLevel = row_data[8]  # 安全等级
            securityDesign = row_data[9]  # 安全设计
            
            
            # 准备SQL插入语句
            sql2="""
            INSERT INTO `audit-report-system`.requirement_design_templates
(access_type, application_function, category, client_type, created_at, details, project_type, security_design, security_level, sub_category, updated_at)
VALUES(%s, %s, %s, %s, NOW(), %s, %s, %s, %s, %s, NOW());
"""
            # 执行插入
            cursor.execute(sql2, (
                accessType,  # accessType
                applicationFunction,  # applicationFunction
                category,  # category
                clientType,  # clientType
                details,  # fixStatus
                projectType or '',  # projectType
                securityDesign or '',  # securityDesign
                securityLevel or '',  # securityLevel
                subCategory or '',  # subCategory
            ))
            
            inserted_count += 1
            print(f"成功插入第{row+1}行数据")
            
        except Exception as e:
            skipped_count += 1
            print(f"处理第{row+1}行时出错：{str(e)}")
            print(len(securityDesign))
            continue
    
    # 提交事务
    conn.commit()
    print(f"\n数据导入完成！")
    print(f"成功插入：{inserted_count} 条记录")
    print(f"跳过：{skipped_count} 条记录")
    
except Exception as e:
    print(f"操作出错：{str(e)}")
    import traceback
    traceback.print_exc()
    conn.rollback()
finally:
    # 关闭连接
    if 'cursor' in locals():
        cursor.close()
    if 'conn' in locals():
        conn.close()
    print("\n数据库连接已关闭")
