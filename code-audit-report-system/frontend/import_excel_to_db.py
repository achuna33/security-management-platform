import xlrd
import pymysql
import sys
import datetime

# 设置中文字体支持
sys.stdout.reconfigure(encoding='utf-8')

# 将Excel日期转换为中文日期格式（如：2023年12月25日）
def convert_to_chinese_date(excel_date_value):
    if not excel_date_value or excel_date_value == '':
        return None
    
    try:
        # 检查是否为Excel日期序列号（浮点数）
        if isinstance(excel_date_value, float):
            # 使用xlrd将Excel日期序列号转换为datetime对象
            date_obj = xlrd.xldate_as_datetime(excel_date_value, 0)  # 0表示使用1900日期系统
        else:
            # 如果是字符串格式，尝试转换
            date_obj = datetime.datetime.strptime(excel_date_value, '%Y-%m-%d')
        
        # 转换为中文日期格式
        return f"{date_obj.year}年{date_obj.month}月{date_obj.day}日"
    except Exception as e:
        print(f"日期转换错误: {excel_date_value} -> {str(e)}")
        return excel_date_value  # 转换失败时返回原始值

# 转义SQL参数值
def escape_sql_value(value):
    if value is None:
        return 'NULL'
    elif isinstance(value, str):
        # 转义单引号和反斜杠
        value = value.replace('\\', '\\\\').replace("'", "''")
        return f"'{value}'"
    else:
        return str(value)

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
excel_path = "/Users/ayahaoe/Downloads/临时文件/安全漏洞清单.xlsx"

# SQL输出文件路径
sql_output_path = "/Users/ayahaoe/Downloads/临时文件/vulnerabilities_insert.sql"

# 连接数据库
try:
    conn = pymysql.connect(**db_config)
    cursor = conn.cursor()
    print("数据库连接成功！")
    
    # 打开SQL输出文件
    sql_file = open(sql_output_path, 'w', encoding='utf-8')
    sql_file.write("-- 安全漏洞清单数据导入SQL\n")
    sql_file.write("-- 生成时间: " + datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S') + "\n\n")
    
    # 读取Excel文件
    workbook = xlrd.open_workbook(excel_path)
    sheet = workbook.sheet_by_name('渗透测试')  # 读取渗透测试工作表
    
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
    
    # 漏洞类型映射
    type_mapping = {
        'SQL注入': 'SQL_INJECTION',
        'XSS': 'XSS',
        'CSRF': 'CSRF',
        '文件上传': 'FILE_UPLOAD',
        '未授权访问': 'UNAUTHORIZED_ACCESS',
        '命令执行': 'COMMAND_EXECUTION',
        '信息泄露': 'INFORMATION_DISCLOSURE',
        '其他': 'OTHER'
    }
    
    # 风险等级映射
    severity_mapping = {
        '高': '高危',
        '中': '中危',
        '低': '低危'
    }
    
    # 状态映射
    status_mapping = {
        '已整改': '已修复',
        '未整改': '未修复',
        '整改中': '未修复',
        '未发现漏洞': '未发现漏洞'
    }
    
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
            
            system_name = row_data[1]  # 系统名称
            system_version = row_data[0]  # 版本
            vulnerability_name = row_data[4]  # 漏洞名称
            vulnerability_description = row_data[5]  # 漏洞详情
            risk_level = row_data[6]  # 风险等级
            discovery_date_str = convert_to_chinese_date(row_data[7])  # 发现日期（转换为中文格式）
            fix_date_str = convert_to_chinese_date(row_data[9])  # 整改日期（转换为中文格式）
            status = row_data[10]  # 状态
            print(system_name,system_version,vulnerability_name,vulnerability_description,risk_level,discovery_date_str,fix_date_str,status)
            #print(row_data[0],row_data[1],row_data[2],row_data[3],row_data[4],row_data[5],row_data[6],row_data[7],row_data[8],row_data[9],row_data[10],row_data[11],row_data[12],row_data[13],row_data[14],row_data[15],row_data[16])
            if  row_data[0]!=None :
                Data = row_data[0].strip()
                print(Data)

            if  system_version ==None:
                system_version = Data
                if row_data[1]!=None:
                    system_version = system_version+row_data[1].strip()
            # 检查必要字段是否存在
            if not system_name :
                skipped_count += 1
                print(f"跳过第{row+1}行：缺少系统名称或漏洞名称")
                print(row_data[0],row_data[1],row_data[2],row_data[3],row_data[4],row_data[5],row_data[6],row_data[7],row_data[8],row_data[9],row_data[10],row_data[11],row_data[12],row_data[13],row_data[14],row_data[15],row_data[16])

                continue
            
            # 映射值
            type_value = type_mapping.get('其他')  # 默认类型
            severity_value = severity_mapping.get(risk_level, '')  # 默认中危
            status_value = status_mapping.get(status, 'UNFIXED')  # 默认未整改
            
            # 准备SQL插入语句
            sql = """
                INSERT INTO vulnerabilities 
                (name, system_name, system_version, fix_status, vul_content, severity, 
                 discovery_date,discovery_type, fix_date, discovered_by, remarks, updated_at) 
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW())
            """
            
            # 准备插入参数
            params = (
                vulnerability_name,  # name
                system_name,  # systemName
                system_version or '未知版本',  # systemVersion
                status_value,  # fixStatus
                vulnerability_description or '',  # vulContent
                severity_value,  # severity
                discovery_date_str,  # discoveryDate
                '渗透测试',  # discoveryType
                fix_date_str,  # fixDate
                1,  # discoveredBy - 默认用户ID为1
                '',  # remarks
            )
            
            # 构建完整的SQL语句
            escaped_params = [escape_sql_value(p) for p in params]
            full_sql = sql.strip() + ';'  # 确保有分号
            # 替换占位符
            for param in escaped_params:
                full_sql = full_sql.replace('%s', param, 1)
            
            # 写入SQL文件
            sql_file.write(full_sql + '\n')
            
            inserted_count += 1
            print(f"成功生成第{row+1}行SQL")
            
        except Exception as e:
            skipped_count += 1
            print(f"处理第{row+1}行时出错：{str(e)}")
            continue
    
    # 关闭SQL文件
    sql_file.close()
    print(f"\nSQL文件生成完成！")
    print(f"SQL输出路径：{sql_output_path}")
    print(f"成功生成：{inserted_count} 条SQL语句")
    print(f"跳过：{skipped_count} 条记录")
    
except Exception as e:
    print(f"操作出错：{str(e)}")
    import traceback
    traceback.print_exc()
    if 'sql_file' in locals():
        sql_file.close()
finally:
    # 关闭连接
    if 'cursor' in locals():
        cursor.close()
    if 'conn' in locals():
        conn.close()
    print("\n数据库连接已关闭")
