using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

record SourceFile(string Path, string Module, string Text, string Hash);

static class Scanner
{
    static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase)
        { ".kt", ".kts", ".java", ".xml", ".gradle", ".toml", ".properties", ".pro", ".aidl", ".sql", ".md", ".json" };

    // "bin" and "packages" are not skipped: they can be real Java/Kotlin package names.
    static readonly HashSet<string> SkipDirs = new(StringComparer.OrdinalIgnoreCase)
        { ".git", ".svn", ".gradle", ".idea", ".kotlin", ".cxx", ".externalNativeBuild", "captures", "node_modules", "claude-context" };

    // Resource folders that are mostly graphics noise, plus Room schema dumps
    static readonly Regex SkipPaths = new(
        @"(^|/)res/(drawable|mipmap|font|raw|anim|animator)[^/]*/" +
        @"|(^|/)res/values-[^/]+/(strings|arrays|plurals)[^/]*\.xml$" +  // translations
        @"|(^|/)schemas/.*\.json$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    static readonly Regex SkipFiles = new(
        @"^(local|keystore|secrets?|signing)\.properties$|^google-services\.json$|^agconnect-services\.json$" +
        @"|^\.env|\.min\.js$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    static readonly Regex[] Secrets =
    [
        // val apiKey = "..."   password: "..."
        Rx(@"(?<key>(password|passwd|pwd|secret|api[_-]?key|token)\w*[""']?\s*[:=]\s*[$@]*[""'])(?<value>[^""'\r\n]{3,})(?=[""'])"),
        // Password=...; inside connection strings
        Rx(@"(?<key>\b(password|pwd)=)(?<value>[^;""'\s{}()]{3,})(?=[;""'])"),
        // Groovy: storePassword "..."
        Rx(@"(?<key>\b(storePassword|keyPassword)\s+[""'])(?<value>[^""'\r\n]+)(?=[""'])"),
        // <string name="api_key">...</string>
        Rx(@"(?<key><string\s+name=""[^""]*(password|secret|api_?key|token)[^""]*""[^>]*>)(?<value>[^<@]{8,})(?=</string>)"),
        // buildConfigField("String", "API_KEY", "\"...\"")
        Rx(@"(?<key>(buildConfigField|resValue)\b[^\r\n]*?(PASSWORD|SECRET|API_?KEY|TOKEN)\w*[""']\s*,\s*[""'](\\"")?)(?<value>[^""'\\\r\n]{3,})"),
        // Google API keys anywhere (manifest meta-data, etc.)
        Rx(@"(?<key>)AIza[0-9A-Za-z_\-]{35}")
    ];

    // Unquoted key=value, applied to .properties files only
    static readonly Regex PropertySecret = Rx(
        @"(?<key>^[ \t]*[\w.\-]*(password|secret|token|api[_.\-]?key)[\w.\-]*[ \t]*[=:][ \t]*)(?<value>[^\r\n]+)");

    static Regex Rx(string pattern) =>
        new(pattern, RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.Compiled);

    public static string Redact(string input)
    {
        foreach (var rx in Secrets)
            input = rx.Replace(input, "${key}***REDACTED***");
        return input;
    }

    public static List<SourceFile> Scan(string root)
    {
        var options = new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        var candidates = new List<string>();
        var pending = new Stack<string>([root]);

        while (pending.Count > 0)
        {
            var dir = pending.Pop();
            foreach (var sub in Directory.EnumerateDirectories(dir, "*", options))
            {
                var name = Path.GetFileName(sub);
                if (SkipDirs.Contains(name)) continue;
                // Skip Gradle output folders, but keep a source package called "build"
                var rel = "/" + Path.GetRelativePath(root, sub).Replace('\\', '/');
                if (name.Equals("build", StringComparison.OrdinalIgnoreCase) && !rel.Contains("/src/")) continue;
                pending.Push(sub);
            }

            foreach (var file in Directory.EnumerateFiles(dir, "*", options))
            {
                var name = Path.GetFileName(file);
                if (!Extensions.Contains(Path.GetExtension(file)) || SkipFiles.IsMatch(name)) continue;
                var relative = Path.GetRelativePath(root, file).Replace('\\', '/');
                if (SkipPaths.IsMatch(relative)) continue;
                if (new FileInfo(file).Length > 500_000)
                {
                    Console.WriteLine($"Skipped (too large): {file}");
                    continue;
                }
                candidates.Add(relative);
            }
        }

        // A Gradle module is any folder holding build.gradle or build.gradle.kts
        var moduleRoots = candidates
            .Where(p => System.IO.Path.GetFileName(p) is "build.gradle" or "build.gradle.kts")
            .Select(p => p.Contains('/') ? p[..p.LastIndexOf('/')] : "")
            .Where(d => d.Length > 0)
            .OrderByDescending(d => d.Length)
            .ToList();

        var results = new ConcurrentBag<SourceFile>();
        Parallel.ForEach(candidates, relative =>
        {
            var text = Redact(File.ReadAllText(Path.Combine(root, relative)));
            if (relative.EndsWith(".properties", StringComparison.OrdinalIgnoreCase))
                text = PropertySecret.Replace(text, "${key}***REDACTED***");
            var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
            results.Add(new SourceFile(relative, ResolveModule(relative, moduleRoots), text, hash));
        });

        return results.OrderBy(f => f.Path, StringComparer.OrdinalIgnoreCase).ToList();
    }

    // e.g. app_ui, app_data, app_res, app_test, feature_login_ui
    static string ResolveModule(string relative, List<string> moduleRoots)
    {
        var root = moduleRoots.FirstOrDefault(m => relative.StartsWith(m + "/", StringComparison.Ordinal));
        if (root == null) return "_root";

        var module = root.Replace('/', '_');
        var parts = relative[(root.Length + 1)..].Split('/');
        if (parts.Length < 3 || parts[0] != "src") return module;
        if (parts[1].Contains("test", StringComparison.OrdinalIgnoreCase)) return module + "_test";
        if (parts[2] == "res") return module + "_res";
        if (parts[2] is not ("java" or "kotlin")) return module;

        // Split by architecture folder; edit this list to match your package names
        var layer = parts.Skip(3).SkipLast(1).FirstOrDefault(p => p.ToLowerInvariant() is
            "ui" or "data" or "domain" or "di" or "network" or "api" or "model" or "models" or "util" or "utils" or
            "activity" or "activities" or "fragment" or "fragments" or "adapter" or "adapters" or
            "viewmodel" or "repository" or "service" or "services" or "database");
        return layer == null ? module : $"{module}_{layer.ToLowerInvariant()}";
    }
}
