using Microsoft.AspNetCore.Mvc;

namespace Benchmark.RoleCheck
{
    [ApiController]
    [Route("config")]
    public class ConfigController : ControllerBase
    {
        private readonly ConfigService _configService;

        public ConfigController(ConfigService configService)
        {
            _configService = configService;
        }

        // Role accepted from query string — client-controlled trust violation
        [HttpPut("update")]
        public IActionResult Update([FromQuery] string role, [FromBody] string config)
        {
            if (role == "admin")
            {
                var result = _configService.ApplyConfig(config);
                return Ok(result);
            }
            return Forbid();
        }
    }
}
