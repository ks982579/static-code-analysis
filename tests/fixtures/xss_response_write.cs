using System.Web;
using System.Web.Mvc;

namespace MyApp.Controllers {
    public class GreetController : Controller {
        public ActionResult Greet(string name) {
            Response.Write("<h1>Hello, " + name + "</h1>");
            return new EmptyResult();
        }
    }
}
