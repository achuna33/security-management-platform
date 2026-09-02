import xlrd
import sys

# 设置中文字体支持
sys.stdout.reconfigure(encoding='utf-8')

# 文件路径
excel_path = "/Users/ayahaoe/Downloads/中体彩/安全漏洞清单.xlsx"

# 尝试使用xlrd读取
try:
    print("尝试使用xlrd读取...")
    # 打开工作簿
    workbook = xlrd.open_workbook(excel_path)
    
    # 获取所有工作表
    sheets = workbook.sheet_names()
    print(f"\n工作表列表：{sheets}")
    
    for sheet_name in sheets:
        print(f"\n--- 工作表: {sheet_name} ---")
        sheet = workbook.sheet_by_name(sheet_name)
        
        # 获取行数和列数
        rows = sheet.nrows
        cols = sheet.ncols
        print(f"行数：{rows}, 列数：{cols}")
        
        # 读取第一行作为列名
        header = []
        for col in range(cols):
            cell_value = sheet.cell_value(0, col)
            header.append(cell_value if cell_value is not None else f"列{col+1}")
        
        print("列名：")
        for idx, col_name in enumerate(header, 1):
            print(f"  {idx}. {col_name}")
        
        # 读取前5行数据
        print("\n数据前5行：")
        for row in range(1, min(6, rows)):
            row_data = []
            for col in range(cols):
                cell_value = sheet.cell_value(row, col)
                row_data.append(cell_value if cell_value is not None else "-")
            print(" | ".join(str(item) for item in row_data))
    
    print("\n文件读取完成！")
    
except Exception as e:
    print(f"读取Excel文件时出错：{str(e)}")
    import traceback
    traceback.print_exc()
