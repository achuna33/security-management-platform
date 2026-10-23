using System.Collections.Specialized;

// 链证据 fixture 的最小可解析类型：真实 ASP.NET/SqlClient 在 worker 无引用程序集时
// 是 error-type（IOperation 退化为 Invalid），跨函数调用与 ctor 无法产生
// IInvocationOperation/IObjectCreationOperation——本 fixture 用可解析替身走通
// CompilationTaintEngine 的真实 IOperation 路径（源/汇按类型名与属性名匹配 spec）。
public class HttpRequest
{
    public NameValueCollection Query { get; } = new NameValueCollection();
}

public class SqlCommand
{
    public SqlCommand(string cmdText)
    {
    }

    public void ExecuteNonQuery()
    {
    }
}
