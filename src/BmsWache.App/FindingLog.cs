using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using BmsWache.Core.Intervention;
using BmsWache.Core.Memory;
using BmsWache.Core.Scoring;

namespace BmsWache.App;

public sealed class FindingLog
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly string _textPath;
    private readonly string _jsonPath;
    private readonly object _gate = new();

    public FindingLog(string directory)
    {
        Directory.CreateDirectory(directory);
        _textPath = Path.Combine(directory, "wache.log");
        _jsonPath = Path.Combine(directory, "befunde.jsonl");
    }

    public string TextPath => _textPath;

    public void Write(string message, string level = "INFO")
    {
        string line = $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss.fff}  [{level}]  {message}";

        lock (_gate)
        {
            File.AppendAllText(_textPath, line + Environment.NewLine);
        }

        Console.ForegroundColor = level switch
        {
            "ALARM" => ConsoleColor.Red,
            "WARN" => ConsoleColor.Yellow,
            _ => ConsoleColor.DarkGray,
        };
        Console.WriteLine(line);
        Console.ResetColor();
    }

    public void RecordJson(object finding)
    {
        string json = JsonSerializer.Serialize(finding, SerializerOptions);

        lock (_gate)
        {
            File.AppendAllText(_jsonPath, json + Environment.NewLine);
        }
    }

    public void Record(InterventionRequest request)
    {
        ThreatAssessment assessment = request.Assessment;
        MemoryReport? memory = request.Memory;
        bool frozen = request.Suspended;

        var finding = new
        {
            timestamp = DateTimeOffset.Now,
            verdict = assessment.Verdict,
            score = assessment.Score,
            process = new
            {
                id = assessment.Process.ProcessId,
                name = assessment.Process.Name,
                path = assessment.Process.ImagePath,
                signature = assessment.Process.Signature,
                signer = assessment.Process.Signer,
                parent = assessment.Process.ParentDescription,
            },
            reasons = assessment.Reasons.Select(reason => new
            {
                code = reason.Code,
                points = reason.Points,
                vaults = reason.Vaults,
                detail = reason.Detail,
            }),
            foreignVaults = assessment.ForeignVaults,
            paths = assessment.Paths,
            frozen,
            network = request.NetworkBlock is null ? null : new
            {
                blocked = request.NetworkBlock.Succeeded,
                rule = request.NetworkBlock.RuleName,
                error = request.NetworkBlock.Error,
            },
            memory = memory is null || !memory.Accessible ? null : new
            {
                unbackedRegions = memory.UnbackedRegions.Count,
                unbackedBytes = memory.UnbackedBytes,
                hardEvidence = memory.HasHardEvidence,
                alteredExports = memory.AlteredExports.Select(export => new
                {
                    export.Module,
                    export.Function,
                    export.Pattern,
                }),
            },
        };

        string json = JsonSerializer.Serialize(finding, SerializerOptions);

        lock (_gate)
        {
            File.AppendAllText(_jsonPath, json + Environment.NewLine);
        }
    }
}
