using System.IO;
using Microsoft.AspNetCore.Mvc;

public class FileController : Controller
{
    [HttpGet("/files")]
    public string Read([FromQuery] string path)
    {
        return File.ReadAllText("/data/share/" + path);
    }
}
