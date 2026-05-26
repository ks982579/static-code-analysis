using System.Net.Http;
using System.Threading.Tasks;
using System.Web.Mvc;

namespace MyApp.Controllers {
    public class ProxyController : Controller {
        private readonly HttpClient _client = new HttpClient();

        public async Task<ActionResult> Fetch(string url) {
            var response = await _client.GetAsync(url);
            var body = await response.Content.ReadAsStringAsync();
            return Content(body);
        }
    }
}
