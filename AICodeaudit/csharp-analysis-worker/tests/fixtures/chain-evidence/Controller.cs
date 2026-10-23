public class SearchController
{
    public void Run(HttpRequest request)
    {
        var name = request.Query["name"];
        var svc = new UserService();
        svc.Find(name);
    }
}
