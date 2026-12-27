namespace JTS.WindowsCompanion.ReleaseManifestTool;

internal static class Program
{
    private const string Usage = """
        JTS Windows Companion release manifest tool (.NET 8)
          keygen --private-key <new-private.pem>
          public-key --private-key <private.pem> --output <new-public.pem>
          sign --private-key <private.pem> --release-id <id> --output <new-release.json> --file <payload.exe> [--file <payload.exe> ...]
          sign-bundle --private-key <private.pem> --release-id <id> --output <new-release.json> --file <payload.exe-or-dll> [--file <payload.exe-or-dll> ...]
          sign-update --private-key <private.pem> --repository <owner/repo> --release-id <id> --version <semver> --sequence <int> --asset <update.zip> --output <new-update.json> [--min-sequence <int>]
        Private keys are never printed or copied into release artifacts. Outputs must not exist.
        """;

    public static int Main(string[] args)
    {
        if (args.Length == 0 || args is ["--help"] or ["-h"])
        {
            Console.WriteLine(Usage);
            return args.Length == 0 ? 2 : 0;
        }

        try
        {
            var options = new Dictionary<string, string>(StringComparer.Ordinal);
            var files = new List<string>();
            for (var index = 1; index < args.Length; index += 2)
            {
                if (index + 1 >= args.Length || string.IsNullOrWhiteSpace(args[index + 1]))
                    throw new ArgumentException("Every option requires a nonempty value.");
                var option = args[index];
                if (option == "--file")
                    files.Add(args[index + 1]);
                else if (!options.TryAdd(option, args[index + 1]))
                    throw new ArgumentException("Duplicate option.");
            }

            var allowed = args[0] switch
            {
                "keygen" => new[] { "--private-key" },
                "public-key" => new[] { "--private-key", "--output" },
                "sign" or "sign-bundle" => new[] { "--private-key", "--release-id", "--output" },
                "sign-update" => new[] { "--private-key", "--repository", "--release-id", "--version", "--sequence", "--asset", "--output" },
                _ => throw new ArgumentException("Unknown command."),
            };
            var optional = args[0] == "sign-update" ? new[] { "--min-sequence" } : Array.Empty<string>();
            if (allowed.Any(name => !options.ContainsKey(name))
                || options.Keys.Any(name => !allowed.Contains(name, StringComparer.Ordinal) && !optional.Contains(name, StringComparer.Ordinal))
                || (args[0] is not ("sign" or "sign-bundle") && files.Count != 0))
                throw new ArgumentException("Missing or unsupported option.");

            switch (args[0])
            {
                case "keygen":
                    ReleaseSigning.GeneratePrivateKey(options["--private-key"]);
                    break;
                case "public-key":
                    ReleaseSigning.ExportPublicKey(options["--private-key"], options["--output"]);
                    break;
                case "sign":
                    ReleaseSigning.SignManifest(options["--private-key"], options["--release-id"], files, options["--output"]);
                    break;
                case "sign-bundle":
                    ReleaseSigning.SignBundleManifest(options["--private-key"], options["--release-id"], files, options["--output"]);
                    break;
                case "sign-update":
                {
                    if (!long.TryParse(options["--sequence"], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var sequence) || sequence < 1)
                        throw new ArgumentException("Sequence must be a positive integer.");
                    long minimumSequence = 0;
                    if (options.TryGetValue("--min-sequence", out var minSeqText)
                        && (!long.TryParse(minSeqText, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out minimumSequence) || minimumSequence < 0 || minimumSequence > sequence))
                    {
                        throw new ArgumentException("Minimum sequence must be between 0 and sequence.");
                    }
                    ReleaseSigning.SignUpdateManifest(
                        options["--private-key"],
                        options["--repository"],
                        options["--release-id"],
                        options["--version"],
                        sequence,
                        options["--asset"],
                        options["--output"],
                        minimumSequence);
                    break;
                }
            }
            Console.WriteLine("Release signing command completed.");
            return 0;
        }
        catch (Exception error) when (error is ArgumentException or IOException or UnauthorizedAccessException
            or System.Security.Cryptography.CryptographicException or NotSupportedException)
        {
            // Never echo key input, command arguments, or provider exception data.
            Console.Error.WriteLine($"Release signing command failed ({error.GetType().Name}). Check the command, P-256 private key, file permissions, and new output paths.");
            return 1;
        }
    }
}
