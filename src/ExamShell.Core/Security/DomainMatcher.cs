using System.Text.RegularExpressions;

namespace ExamShell.Core.Security;

public class DomainMatcher
{
    private readonly HashSet<string> _exactDomains = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<Regex> _wildcardPatterns = new();

    public DomainMatcher(string primaryUrl, IEnumerable<string> allowedAuthDomains)
    {
        if (Uri.TryCreate(primaryUrl, UriKind.Absolute, out var primaryUri))
        {
            AddPattern(primaryUri.Host);
        }

        foreach (var domain in allowedAuthDomains)
        {
            if (!string.IsNullOrWhiteSpace(domain))
            {
                AddPattern(domain.Trim());
            }
        }
    }

    public void AddPattern(string pattern)
    {
        var clean = pattern.Trim();
        if (clean.StartsWith("*."))
        {
            var suffix = clean[2..]; // e.g. "google.com" or "google.*"
            if (suffix.Contains('*'))
            {
                var escaped = Regex.Escape(suffix).Replace(@"\*", ".*");
                var regexPattern = @"^(?:[a-zA-Z0-9-]+\.)*" + escaped + "$";
                _wildcardPatterns.Add(new Regex(regexPattern, RegexOptions.IgnoreCase | RegexOptions.Compiled));
            }
            else
            {
                var regexPattern = @"^(?:[a-zA-Z0-9-]+\.)*" + Regex.Escape(suffix) + "$";
                _wildcardPatterns.Add(new Regex(regexPattern, RegexOptions.IgnoreCase | RegexOptions.Compiled));
                _exactDomains.Add(suffix);
            }
        }
        else if (clean.Contains('*'))
        {
            var regexPattern = "^" + Regex.Escape(clean).Replace(@"\*", ".*") + "$";
            _wildcardPatterns.Add(new Regex(regexPattern, RegexOptions.IgnoreCase | RegexOptions.Compiled));
        }
        else
        {
            _exactDomains.Add(clean);
        }
    }

    /// <summary>
    /// Checks whether a given URI is permitted by the allow-list.
    /// </summary>
    public bool IsUriAllowed(string? uriString)
    {
        if (string.IsNullOrWhiteSpace(uriString))
        {
            return false;
        }

        if (uriString.StartsWith("data:", StringComparison.OrdinalIgnoreCase) ||
            uriString.StartsWith("blob:", StringComparison.OrdinalIgnoreCase) ||
            uriString.Equals("about:blank", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!Uri.TryCreate(uriString, UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
        {
            return false;
        }

        return IsHostAllowed(uri.Host);
    }

    /// <summary>
    /// Checks whether a given hostname is permitted by the allow-list.
    /// </summary>
    public bool IsHostAllowed(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        var cleanHost = host.Trim();

        if (_exactDomains.Contains(cleanHost))
        {
            return true;
        }

        foreach (var pattern in _wildcardPatterns)
        {
            if (pattern.IsMatch(cleanHost))
            {
                return true;
            }
        }

        return false;
    }
}
