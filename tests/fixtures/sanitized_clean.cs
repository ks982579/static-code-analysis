using System.Data.SqlClient;
using System.Web;
using System.Web.Mvc;

namespace MyApp.Controllers {
    public class SafeController : Controller {
        public ActionResult SafeSearch(string query) {
            // Parameterized query — taint is cleared by SqlParameter
            var conn = new SqlConnection("Server=localhost;Database=mydb;");
            conn.Open();
            var cmd = new SqlCommand("SELECT * FROM products WHERE name = @name", conn);
            var param = new SqlParameter("@name", query);
            cmd.Parameters.Add(param);
            var reader = cmd.ExecuteReader();
            return View(reader);
        }

        public ActionResult SafeGreet(string name) {
            // HTML encoding clears XSS taint
            var encoded = HttpUtility.HtmlEncode(name);
            Response.Write("<h1>Hello, " + encoded + "</h1>");
            return new EmptyResult();
        }
    }
}
