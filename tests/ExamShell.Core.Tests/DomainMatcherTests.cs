using ExamShell.Core.Security;
using Xunit;

namespace ExamShell.Core.Tests;

public class DomainMatcherTests
{
    [Theory]
    [InlineData("https://ps.bitsathy.ac.in/login", true)]
    [InlineData("https://ps.bitsathy.ac.in/exam/test", true)]
    [InlineData("http://ps.bitsathy.ac.in", true)]
    [InlineData("https://accounts.google.com/o/oauth2/auth", true)]
    [InlineData("https://ssl.gstatic.com/accounts/ui/avatar_2x.png", true)]
    [InlineData("https://fonts.gstatic.com/s/inter/v13/UcCO3FwrK3iLTeHuS_fvQtMwCp50KnMw2boKoduKmMEVuLyfAZ9hiA.woff2", true)]
    [InlineData("https://apis.google.com/js/api.js", true)]
    [InlineData("https://content.googleapis.com/drive/v3", true)]
    [InlineData("data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==", true)]
    [InlineData("blob:https://ps.bitsathy.ac.in/1234-5678", true)]
    [InlineData("about:blank", true)]
    [InlineData("https://google.com", false)]
    [InlineData("https://bing.com", false)]
    [InlineData("https://github.com", false)]
    [InlineData("https://evil-gstatic.com", false)]
    [InlineData("https://attacker.com?redirect=ps.bitsathy.ac.in", false)]
    [InlineData("file:///C:/secret.txt", false)]
    [InlineData("javascript:alert(1)", false)]
    public void IsUriAllowed_ValidatesCorrectly(string url, bool expected)
    {
        var allowedAuthDomains = new List<string>
        {
            "accounts.google.com",
            "accounts.youtube.com",
            "*.gstatic.com",
            "*.googleusercontent.com",
            "apis.google.com",
            "content.googleapis.com"
        };

        var matcher = new DomainMatcher("https://ps.bitsathy.ac.in", allowedAuthDomains);
        var result = matcher.IsUriAllowed(url);

        Assert.Equal(expected, result);
    }
}
