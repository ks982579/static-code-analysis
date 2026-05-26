using System.Data.SqlClient;
using System.Web.Mvc;

namespace MyApp.Controllers {
    public class UserController : Controller {
        public ActionResult Profile(string userId) {
            var sql = BuildQuery(userId);
            var conn = new SqlConnection("Server=localhost;Database=mydb;");
            conn.Open();
            var cmd = new SqlCommand(sql, conn);
            cmd.ExecuteNonQuery();
            return View();
        }

        private string BuildQuery(string input) {
            return "SELECT * FROM users WHERE id = '" + input + "'";
        }
    }
}
