using System.Web.Mvc;

namespace MyApp.Controllers {
    public class AuthController : Controller {
        public ActionResult Login(string returnUrl, string username, string password) {
            // No validation of returnUrl — open redirect
            return Redirect(returnUrl);
        }
    }
}
