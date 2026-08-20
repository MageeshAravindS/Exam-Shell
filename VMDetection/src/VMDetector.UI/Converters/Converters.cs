using System.Globalization;
using System.Windows.Data;
using System.Windows.Media;
using VMDetector.Core.Models;

namespace VMDetector.UI.Converters;

public class HexColorToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is string hex && !string.IsNullOrEmpty(hex))
        {
            try
            {
                var color = (Color)ColorConverter.ConvertFromString(hex);
                return new SolidColorBrush(color);
            }
            catch
            {
                // Fallback
            }
        }
        return new SolidColorBrush(Colors.SlateGray);
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw experimentalNotSupported();

    private static Exception experimentalNotSupported() => new NotImplementedException();
}

public class SeverityToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is EvidenceSeverity severity)
        {
            return severity switch
            {
                EvidenceSeverity.Critical => new SolidColorBrush(Color.FromRgb(0xEF, 0x44, 0x44)), // Red
                EvidenceSeverity.High => new SolidColorBrush(Color.FromRgb(0xF9, 0x73, 0x16)),     // Orange
                EvidenceSeverity.Medium => new SolidColorBrush(Color.FromRgb(0xF5, 0x9E, 0x0B)),   // Amber
                EvidenceSeverity.Low => new SolidColorBrush(Color.FromRgb(0x3B, 0x82, 0xF6)),      // Blue
                _ => new SolidColorBrush(Color.FromRgb(0x64, 0x74, 0x8B))                          // Slate
            };
        }
        return new SolidColorBrush(Colors.Gray);
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotImplementedException();
}

public class TriggeredToBackgroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is bool isTriggered && isTriggered)
        {
            return new SolidColorBrush(Color.FromArgb(0x22, 0xEF, 0x44, 0x44)); // Subtle red tinted bg
        }
        return new SolidColorBrush(Color.FromArgb(0x18, 0xFF, 0xFF, 0xFF)); // Default dark card
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotImplementedException();
}
