import pandas as pd
import sys

# 设置中文字体支持
sys.stdout.reconfigure(encoding='utf-8')

# 文件路径
excel_path = "/Users/ayahaoe/Downloads/中体彩/安全漏洞清单.xlsx"

# 读取Excel文件
try:
    # 使用openpyxl引擎，不读取格式
    df = pd.read_excel(excel_path, engine='openpyxl', keep_default_na=False)
    
    # 打印数据基本信息
    print("Excel文件读取成功！")
    print(f"数据形状：{df.shape}")
    print("列名：")
    for col in df.columns:
        print(f"  - {col}")
    
    print("\n数据前5行：")
    print(df.head().to_string(index=False, na_rep='-'))
    
    # 如果数据量大，只打印前20行
    if len(df) > 5:
        print(f"\n数据共 {len(df)} 行，由于数据量较大，仅显示前5行。")
    
    # 检查是否有空值
    print("\n空值检查：")
    for col in df.columns:
        null_count = df[col].isnull().sum()
        if null_count > 0:
            print(f"  - {col}: {null_count} 个空值")
        else:
            print(f"  - {col}: 无空值")
            
except Exception as e:
    print(f"使用openpyxl引擎读取出错：{str(e)}")
    
    try:
        # 尝试使用xlrd引擎（需要.xls格式）
        print("\n尝试使用xlrd引擎读取...")
        df = pd.read_excel(excel_path, engine='xlrd')
        print("Excel文件读取成功！")
        print(f"数据形状：{df.shape}")
        print("列名：")
        for col in df.columns:
            print(f"  - {col}")
        
        print("\n数据前5行：")
        print(df.head().to_string(index=False, na_rep='-'))
        
    except Exception as e2:
        print(f"使用xlrd引擎读取也出错：{str(e2)}")
        print("\n尝试直接列出文件信息：")
        import os
        print(f"文件大小：{os.path.getsize(excel_path)} bytes")
        print("文件权限：{oct(os.stat(excel_path).st_mode)[-3:]}")