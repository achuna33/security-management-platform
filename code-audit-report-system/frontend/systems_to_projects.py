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
excel_path = "/Users/ayahaoe/Library/Containers/com.tencent.WeWorkMac/Data/Documents/Profiles/4C443E2449CBA382FF0F1DA5D93F65E9/Caches/Files/2025-09/133b5fc5161100b33e6b3deb48ffe364/各业务方向人员分工表V1.12.xlsx"

# 连接数据库
try:
    conn = pymysql.connect(**db_config)
    cursor = conn.cursor()
    print("数据库连接成功！")
    
    # 读取Excel文件
    workbook = xlrd.open_workbook(excel_path)
    sheet = workbook.sheet_by_name('工作表1')  # 读取渗透测试工作表
    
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
    
    for row in range(1, rows):
        try:
            # 读取行数据
            row_data = []
            for col in range(sheet.ncols):
                cell_value = sheet.cell_value(row, col)
                row_data.append(cell_value if cell_value != '' else None)
            
            
            # 获取必要字段
            system_name = row_data[8]  # 系统名称
            system_owner = row_data[9]  # 系统负责人
            business_line = row_data[11]  # 业务方向
            

            # 检查必要字段是否存在
            if not system_name :
                skipped_count += 1
                print(f"跳过第{row+1}行：缺少系统名称或漏洞名称")
                print(row_data[0],row_data[1],row_data[2],row_data[3],row_data[4],row_data[5],row_data[6],row_data[7],row_data[8],row_data[9],row_data[10],row_data[11],row_data[12],row_data[13],row_data[14],row_data[15],row_data[16])

                continue

            print(row_data[8],row_data[9],row_data[11])
            if not system_owner:
                system_owner = '未知'
            if not business_line:
                business_line = '未知'
            # 准备SQL插入语句
            sql = """
                INSERT INTO projects 
                (name,description, status, owner_id, updated_at) 
                VALUES (%s,%s, %s, %s, NOW())
            """
            
            # 执行插入
            cursor.execute(sql, (
                system_name,  # systemName
                "暂无描述",
                "active",  # systemOwner
                "6",  # businessLine
            ))
            
            inserted_count += 1
            print(f"成功插入第{row+1}行数据")
            
        except Exception as e:
            skipped_count += 1
            print(f"处理第{row+1}行时出错：{str(e)}")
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
