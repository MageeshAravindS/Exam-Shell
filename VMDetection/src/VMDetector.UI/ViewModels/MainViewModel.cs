using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Windows;
using System.Windows.Input;
using Microsoft.Win32;
using VMDetector.Core;
using VMDetector.Core.Models;

namespace VMDetector.UI.ViewModels;

public class CategoryCardViewModel : INotifyPropertyChanged
{
    public DetectionCategory Category { get; }
    public string Title => Category.ToFriendlyName();

    private int _score;
    public int Score
    {
        get => _score;
        set { _score = value; OnPropertyChanged(); OnPropertyChanged(nameof(ScoreText)); OnPropertyChanged(nameof(IsClean)); }
    }

    private int _triggerCount;
    public int TriggerCount
    {
        get => _triggerCount;
        set { _triggerCount = value; OnPropertyChanged(); OnPropertyChanged(nameof(TriggerCountText)); }
    }

    public string ScoreText => Score > 0 ? $"+{Score} pts" : "0 pts";
    public string TriggerCountText => TriggerCount == 1 ? "1 indicator" : $"{TriggerCount} indicators";
    public bool IsClean => Score == 0;

    public CategoryCardViewModel(DetectionCategory category)
    {
        Category = category;
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    protected void OnPropertyChanged([CallerMemberName] string? prop = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(prop));
}

public class MainViewModel : INotifyPropertyChanged
{
    private readonly VmDetectorEngine _engine = new();
    private DetectionResult? _currentResult;

    private bool _isScanning;
    public bool IsScanning
    {
        get => _isScanning;
        set { _isScanning = value; OnPropertyChanged(); OnPropertyChanged(nameof(CanScan)); }
    }

    public bool CanScan => !IsScanning;

    private string _statusMessage = "Ready to scan";
    public string StatusMessage
    {
        get => _statusMessage;
        set { _statusMessage = value; OnPropertyChanged(); }
    }

    private double _scanProgress;
    public double ScanProgress
    {
        get => _scanProgress;
        set { _scanProgress = value; OnPropertyChanged(); }
    }

    private string _verdictText = "Ready";
    public string VerdictText
    {
        get => _verdictText;
        set { _verdictText = value; OnPropertyChanged(); }
    }

    private string _verdictColorHex = "#64748B";
    public string VerdictColorHex
    {
        get => _verdictColorHex;
        set { _verdictColorHex = value; OnPropertyChanged(); }
    }

    private double _confidencePercentage;
    public double ConfidencePercentage
    {
        get => _confidencePercentage;
        set { _confidencePercentage = value; OnPropertyChanged(); }
    }

    private string _vendorText = "Not scanned";
    public string VendorText
    {
        get => _vendorText;
        set { _vendorText = value; OnPropertyChanged(); }
    }

    private string _summaryText = "Click 'Scan System' to perform a comprehensive hardware and hypervisor probe.";
    public string SummaryText
    {
        get => _summaryText;
        set { _summaryText = value; OnPropertyChanged(); }
    }

    private string _scanMetricsText = "--";
    public string ScanMetricsText
    {
        get => _scanMetricsText;
        set { _scanMetricsText = value; OnPropertyChanged(); }
    }

    private bool _showOnlyTriggered = true;
    public bool ShowOnlyTriggered
    {
        get => _showOnlyTriggered;
        set
        {
            _showOnlyTriggered = value;
            OnPropertyChanged();
            FilterEvidence();
        }
    }

    private string _searchFilter = string.Empty;
    public string SearchFilter
    {
        get => _searchFilter;
        set
        {
            _searchFilter = value;
            OnPropertyChanged();
            FilterEvidence();
        }
    }

    public ObservableCollection<CategoryCardViewModel> CategoryCards { get; } = new();
    public ObservableCollection<EvidenceItem> FilteredEvidence { get; } = new();

    public ICommand ScanCommand { get; }
    public ICommand ExportReportCommand { get; }

    public MainViewModel()
    {
        foreach (DetectionCategory cat in Enum.GetValues<DetectionCategory>())
        {
            CategoryCards.Add(new CategoryCardViewModel(cat));
        }

        ScanCommand = new RelayCommand(async _ => await RunScanAsync(), _ => CanScan);
        ExportReportCommand = new RelayCommand(_ => ExportReport(), _ => _currentResult != null);
    }

    public async Task RunScanAsync()
    {
        if (IsScanning) return;

        IsScanning = true;
        StatusMessage = "Starting system probes...";
        ScanProgress = 0;

        var progress = new Progress<(string ProviderName, int Completed, int Total)>(info =>
        {
            StatusMessage = $"Probing: {info.ProviderName} ({info.Completed}/{info.Total})";
            ScanProgress = (double)info.Completed / info.Total * 100.0;
        });

        try
        {
            var result = await Task.Run(() => _engine.ScanAsync(progress));
            _currentResult = result;
            ApplyResult(result);
            StatusMessage = $"Scan completed in {result.ScanDuration.TotalMilliseconds:F0} ms.";
        }
        catch (Exception ex)
        {
            StatusMessage = $"Error during scan: {ex.Message}";
            MessageBox.Show($"Scan failed: {ex.Message}", "VM Detector Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            IsScanning = false;
        }
    }

    private void ApplyResult(DetectionResult result)
    {
        ConfidencePercentage = result.ConfidencePercentage;
        VerdictText = result.Verdict switch
        {
            DetectionVerdict.BareMetal => "BARE METAL HARDWARE",
            DetectionVerdict.LikelyBareMetal => "LIKELY BARE METAL",
            DetectionVerdict.SuspectedVirtualMachine => "SUSPECTED VIRTUAL MACHINE",
            DetectionVerdict.VirtualMachine => "VIRTUAL MACHINE DETECTED",
            _ => "UNKNOWN"
        };

        VerdictColorHex = result.Verdict switch
        {
            DetectionVerdict.BareMetal => "#10B981",          // Emerald Green
            DetectionVerdict.LikelyBareMetal => "#059669",    // Green
            DetectionVerdict.SuspectedVirtualMachine => "#F59E0B", // Amber
            DetectionVerdict.VirtualMachine => "#EF4444",     // Red
            _ => "#64748B"
        };

        VendorText = result.DominantVendor != HypervisorVendor.None
            ? result.DominantVendor.ToFriendlyName()
            : "None (Physical Hardware)";

        SummaryText = result.SummaryText;
        ScanMetricsText = $"Scan took {result.ScanDuration.TotalMilliseconds:F1} ms • {result.TriggeredEvidence.Count()} triggered of {result.Evidence.Count} probes • {result.ScannedAt:u}";

        foreach (var card in CategoryCards)
        {
            if (result.CategoryScores.TryGetValue(card.Category, out int score))
            {
                card.Score = score;
            }
            card.TriggerCount = result.Evidence.Count(e => e.Category == card.Category && e.IsTriggered);
        }

        FilterEvidence();
    }

    private void FilterEvidence()
    {
        if (_currentResult == null) return;

        FilteredEvidence.Clear();
        var items = _showOnlyTriggered ? _currentResult.TriggeredEvidence : _currentResult.Evidence;

        if (!string.IsNullOrWhiteSpace(_searchFilter))
        {
            items = items.Where(e =>
                e.Name.Contains(_searchFilter, StringComparison.OrdinalIgnoreCase) ||
                e.Details.Contains(_searchFilter, StringComparison.OrdinalIgnoreCase) ||
                e.AssociatedVendor.ToString().Contains(_searchFilter, StringComparison.OrdinalIgnoreCase) ||
                (e.RawValue != null && e.RawValue.Contains(_searchFilter, StringComparison.OrdinalIgnoreCase)));
        }

        foreach (var item in items)
        {
            FilteredEvidence.Add(item);
        }
    }

    private void ExportReport()
    {
        if (_currentResult == null) return;

        var saveFileDialog = new SaveFileDialog
        {
            Title = "Export VM Detection Report",
            Filter = "JSON Report (*.json)|*.json|Markdown Report (*.md)|*.md|Text Report (*.txt)|*.txt",
            FileName = $"VM_Detection_Report_{DateTime.Now:yyyyMMdd_HHmmss}.json"
        };

        if (saveFileDialog.ShowDialog() == true)
        {
            string ext = Path.GetExtension(saveFileDialog.FileName).ToLowerInvariant();
            string content = ext switch
            {
                ".json" => JsonSerializer.Serialize(_currentResult, new JsonSerializerOptions
                {
                    WriteIndented = true,
                    Converters = { new JsonStringEnumConverter() }
                }),
                ".md" => GenerateMarkdownReport(_currentResult),
                _ => GenerateTextReport(_currentResult)
            };

            File.WriteAllText(saveFileDialog.FileName, content);
            MessageBox.Show($"Report successfully exported to:\n{saveFileDialog.FileName}", "Export Successful", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private static string GenerateMarkdownReport(DetectionResult r)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("# Windows VM & Hypervisor Detection Report");
        sb.AppendLine();
        sb.AppendLine($"- **Verdict**: {r.Verdict.ToFriendlyName()}");
        sb.AppendLine($"- **Confidence**: {r.ConfidencePercentage:F1}%");
        sb.AppendLine($"- **Dominant Vendor**: {r.DominantVendor.ToFriendlyName()}");
        sb.AppendLine($"- **Scanned At**: {r.ScannedAt:u}");
        sb.AppendLine($"- **Scan Duration**: {r.ScanDuration.TotalMilliseconds:F1} ms");
        sb.AppendLine();
        sb.AppendLine("## Summary");
        sb.AppendLine(r.SummaryText);
        sb.AppendLine();
        sb.AppendLine("## Category Scores");
        foreach (var (cat, score) in r.CategoryScores)
        {
            sb.AppendLine($"- **{cat.ToFriendlyName()}**: {score} pts");
        }
        sb.AppendLine();
        sb.AppendLine("## Triggered Indicators");
        foreach (var e in r.TriggeredEvidence)
        {
            sb.AppendLine($"### [{e.Severity}] {e.Name} (+{e.Weight} pts)");
            sb.AppendLine($"- **Vendor**: {e.AssociatedVendor.ToFriendlyName()}");
            sb.AppendLine($"- **Details**: {e.Details}");
            if (!string.IsNullOrEmpty(e.RawValue))
            {
                sb.AppendLine($"- **Raw Value**: `{e.RawValue}`");
            }
            sb.AppendLine();
        }
        return sb.ToString();
    }

    private static string GenerateTextReport(DetectionResult r)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("================================================================================");
        sb.AppendLine("                 WINDOWS VM & HYPERVISOR DETECTION REPORT                      ");
        sb.AppendLine("================================================================================");
        sb.AppendLine($"Verdict:         {r.Verdict.ToFriendlyName()}");
        sb.AppendLine($"Confidence:      {r.ConfidencePercentage:F1}%");
        sb.AppendLine($"Dominant Vendor: {r.DominantVendor.ToFriendlyName()}");
        sb.AppendLine($"Scan Time:       {r.ScanDuration.TotalMilliseconds:F1} ms ({r.ScannedAt:u})");
        sb.AppendLine();
        sb.AppendLine($"Summary: {r.SummaryText}");
        sb.AppendLine();
        sb.AppendLine("TRIGGERED INDICATORS:");
        foreach (var e in r.TriggeredEvidence)
        {
            sb.AppendLine($"  * [{e.Severity}] {e.Name} (+{e.Weight} pts | {e.AssociatedVendor.ToFriendlyName()})");
            sb.AppendLine($"    Details: {e.Details}");
            if (!string.IsNullOrEmpty(e.RawValue))
                sb.AppendLine($"    Raw:     {e.RawValue}");
        }
        return sb.ToString();
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    protected void OnPropertyChanged([CallerMemberName] string? prop = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(prop));
}

public class RelayCommand : ICommand
{
    private readonly Action<object?> _execute;
    private readonly Predicate<object?>? _canExecute;

    public RelayCommand(Action<object?> execute, Predicate<object?>? canExecute = null)
    {
        _execute = execute ?? throw new ArgumentNullException(nameof(execute));
        _canExecute = canExecute;
    }

    public bool CanExecute(object? parameter) => _canExecute == null || _canExecute(parameter);
    public void Execute(object? parameter) => _execute(parameter);

    public event EventHandler? CanExecuteChanged
    {
        add => CommandManager.RequerySuggested += value;
        remove => CommandManager.RequerySuggested -= value;
    }
}
