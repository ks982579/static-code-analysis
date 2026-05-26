using System.Data.SqlClient;
using System.Web.Mvc;

namespace MyApp.Controllers {
    public class SearchController : Controller {
        public ActionResult Search(string query) {
            var connStr = "Server=localhost;Database=mydb;";
            var conn = new SqlConnection(connStr);
            conn.Open();

            var sql = "SELECT * FROM products WHERE name = '" + query + "'";
            var cmd = new SqlCommand(sql, conn);
            var reader = cmd.ExecuteReader();

            return View(reader);
        }
    }
}
