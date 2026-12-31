using System.IO.Compression;
using System.Text;

namespace CodexAccountSwitcher.Core;

/// Reads a sub2api account export from a .json file or from the .zip the vendor ships.
public static class Sub2APIJsonFile
{
    public const long MaximumBytes = 32L * 1024 * 1024;

    public static string Read(string path)
    {
        if (path.EndsWith(".zip", StringComparison.OrdinalIgnoreCase)) return ReadZip(path);
        return ReadText(path);
    }

    private static string ReadText(string path)
    {
        var info = new FileInfo(path);
        if (info.Length > MaximumBytes) throw new InvalidDataException("The JSON file is too large.");
        return File.ReadAllText(path, Encoding.UTF8);
    }

    private static string ReadZip(string path)
    {
        using var archive = ZipFile.OpenRead(path);
        foreach (var entry in archive.Entries)
        {
            if (!entry.Name.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) continue;
            if (entry.Length > MaximumBytes) throw new InvalidDataException("The JSON file is too large.");
            using var stream = entry.Open();
            using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            return reader.ReadToEnd();
        }
        throw new InvalidDataException("No JSON file was found in the ZIP archive.");
    }
}
