using Microsoft.AspNetCore.Mvc;

[Route("api/[controller]")]
public class UserController : Controller
{
    [HttpGet("search")]
    public void Search()
    {
    }

    [HttpPost]
    public void Create()
    {
    }

    private void Helper()
    {
    }
}
