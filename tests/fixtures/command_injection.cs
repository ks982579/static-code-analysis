using System.Diagnostics;
using System.Web.Mvc;

namespace MyApp.Controllers {
    public class ReportController : Controller {
        public ActionResult Generate(string filename) {
            var psi = new ProcessStartInfo("convert.exe", filename);
            psi.UseShellExecute = false;
            Process.Start(psi);
            return View();
        }
    }
}
