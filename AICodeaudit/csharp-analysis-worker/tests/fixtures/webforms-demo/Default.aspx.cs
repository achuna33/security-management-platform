using System;
using System.Web.UI;

namespace Demo
{
    public class Default : Page
    {
        protected void Page_Load(object sender, EventArgs e)
        {
            var q = Request["q"];
            Response.Write(q);
        }
    }
}
