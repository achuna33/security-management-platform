import openpyxl
import sys

# 设置中文字体支持
sys.stdout.reconfigure(encoding='utf-8')

# 文件路径
excel_path = "/Users/ayahaoe/Downloads/中体彩/安全漏洞清单.xlsx"

# 尝试使用openpyxl的只读模式读取
try:
    print("尝试使用openpyxl的只读模式读取...")
    # 使用只读模式，忽略样式
    workbook = openpyxl.load_workbook(excel_path, read_only=True, data_only=True)
    
    # 获取所有工作表
    sheets = workbook.sheetnames
    print(f"\n工作表列表：{sheets}")
    
    for sheet_name in sheets:
        print(f"\n--- 工作表: {sheet_name} ---")
        sheet = workbook[sheet_name]
        
        # 获取最大行数和列数
        max_row = sheet.max_row
        max_col = sheet.max_column
        print(f"行数：{max_row}, 列数：{max_col}")
        
        # 读取第一行作为列名
        header = []
        for col in range(1, max_col + 1):
            cell_value = sheet.cell(row=1, column=col).value
            header.append(cell_value if cell_value is not None else f"列{col}")
        
        print("列名：")
        for idx, col_name in enumerate(header, 1):
            print(f"  {idx}. {col_name}")
        
        # 读取前5行数据
        print("\n数据前5行：")
        for row in range(2, min(7, max_row + 1)):
            row_data = []
            for col in range(1, max_col + 1):
                cell_value = sheet.cell(row=row, column=col).value
                row_data.append(cell_value if cell_value is not None else "-")
            print(" | ".join(str(item) for item in row_data))
    
    workbook.close()
    print("\n文件读取完成！")
    
except Exception as e:
    print(f"读取Excel文件时出错：{str(e)}")
    import traceback
    traceback.print_exc()
    print("\n尝试使用文本编辑器打开文件...")
    
    # 尝试以二进制方式读取文件头，确认是否为Excel文件
    try:
        with open(excel_path, 'rb') as f:
            header = f.read(100)
            print(f"\n文件头（前100字节）：")
            print(header.hex())
            # 检查是否为ZIP文件（xlsx文件是ZIP格式）
            if header.startswith(b'PK'):
                print("这是一个ZIP格式的文件（符合xlsx格式）")
            else:
                print("这不是ZIP格式的文件（不符合xlsx格式）")
    except Exception as e2:
        print(f"读取文件头出错：{str(e2)}")