using System.IO;
using Microsoft.AspNetCore.Mvc;

public class FileController : Controller
{
    [HttpGet("/files")]
    public string Read([FromQuery] string path)
    {
        if (path.Contains("..") || path.Contains('/') || path.Contains('\\'))
        {
            return "rejected";
        }
        return File.ReadAllText("/data/share/" + path);
    }
}
