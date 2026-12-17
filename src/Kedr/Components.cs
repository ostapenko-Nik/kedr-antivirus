using System;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;

namespace Kedr;

public partial class MainWindow
{
    private sealed record Theme(string Name, string Canvas, string Side, string Ink, string Sub, string Edge,
        string Selected, string Green, string Wash, string Forest, string Warn);
    private static readonly Theme[] Themes =
    [
        new("Светлая", "#FFFFFF","#F7F7F8","#202123","#62666A","#E5E6E7","#E8E8EA","#08795F","#EDF8F4","#219779","#AC5117"),
        new("Графит", "#212121","#171717","#F1F1F1","#B4B4B4","#424242","#333333","#69DBBA","#213C36","#4AAC95","#FFBB86"),
        new("Север", "#101B2D","#0C1422","#F1F5FE","#A7BBD4","#2B405D","#20344F","#88C5FF","#162E49","#559CDE","#FBBB88")
    ];
    private Theme T => Themes[Math.Clamp(settings.Theme, 0, Themes.Length - 1)];
    private static Brush ColorOf(string color)
    {
        var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(color));
        b.Freeze();
        return b;
    }

    private TextBlock Text(string text, double size = 14, string? color = null, bool bold = false, double top = 0)
        => new()
        {
            Text = text, FontSize = size, FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal,
            Foreground = ColorOf(color ?? T.Ink), TextWrapping = TextWrapping.Wrap,
            VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, top, 0, 0)
        };

    private TextBlock IconText(string symbol, double size, string? color = null)
    {
        var icon = Text(symbol, size, color);
        icon.FontFamily = new FontFamily("Segoe Fluent Icons, Segoe MDL2 Assets");
        return icon;
    }

    private Button ButtonOf(object label, Action action, bool primary = false, string? hint = null)
    {
        var b = new Button
        {
            Content = label, Background = ColorOf(primary ? T.Ink : T.Canvas),
            Foreground = ColorOf(primary ? T.Canvas : T.Ink),
            BorderBrush = ColorOf(primary ? T.Ink : T.Edge), BorderThickness = new Thickness(1),
            FontWeight = FontWeights.SemiBold, Padding = new Thickness(16, 10, 16, 10),
            VerticalAlignment = VerticalAlignment.Center, ToolTip = hint
        };
        AutomationProperties.SetName(b, hint ?? label as string ?? "");
        b.Click += (_, _) => Safe(action);
        return b;
    }

    private static StackPanel Stack(params UIElement[] elements)
    {
        var stack = new StackPanel();
        foreach (var e in elements) stack.Children.Add(e);
        return stack;
    }

    private static StackPanel Line(params UIElement[] elements)
    {
        var stack = Stack(elements);
        stack.Orientation = Orientation.Horizontal;
        stack.VerticalAlignment = VerticalAlignment.Center;
        return stack;
    }

    private static DockPanel Pair(FrameworkElement main, FrameworkElement right)
    {
        var dock = new DockPanel();
        DockPanel.SetDock(right, Dock.Right);
        right.Margin = new Thickness(16, 0, 0, 0);
        dock.Children.Add(right);
        main.VerticalAlignment = VerticalAlignment.Center;
        dock.Children.Add(main);
        return dock;
    }

    private Border Card(UIElement child, int padding = 18, int top = 12)
        => new()
        {
            CornerRadius = new CornerRadius(16), Padding = new Thickness(padding),
            BorderBrush = ColorOf(T.Edge), BorderThickness = new Thickness(1),
            Background = ColorOf(T.Canvas), Child = child, Margin = new Thickness(0, top, 0, 0)
        };

    private void Add(UIElement e) => Body.Children.Add(e);
    private void Section(string label) => Add(Text(label, 18, bold: true, top: 23));

    private FrameworkElement Row(string icon, string name, string detail, FrameworkElement? action = null, string? tone = null)
    {
        var symbol = IconText(icon, 20, tone ?? T.Ink);
        symbol.Margin = new Thickness(0, 0, 16, 0);
        var text = Stack(Text(name, 15, bold: true), Text(detail, 13, T.Sub, top: 4));
        var panel = new DockPanel();
        panel.Children.Add(symbol);
        panel.Children.Add(text);
        return action == null ? panel : Pair(panel, action);
    }

    private FrameworkElement Switch(bool enabled, string name, Action clicked)
    {
        var track = new Border
        {
            Background = ColorOf(enabled ? T.Green : T.Sub), CornerRadius = new CornerRadius(13),
            Width = 43, Height = 24, Padding = new Thickness(3),
            Child = new Ellipse
            {
                Width = 18, Height = 18, Fill = ColorOf(T.Canvas),
                HorizontalAlignment = enabled ? HorizontalAlignment.Right : HorizontalAlignment.Left
            }
        };
        var button = ButtonOf(track, clicked, hint: name + (enabled ? " • Включено" : " • Выключено"));
        button.Padding = new Thickness(4);
        button.BorderThickness = new Thickness(0);
        return button;
    }

    private Button Nav(int index, string symbol, string name)
    {
        var icon = IconText(symbol, 18);
        icon.Margin = new Thickness(0, 0, 13, 0);
        var b = ButtonOf(Line(icon, Text(name, 14, bold: page == index)), () => Navigate(index), hint: name);
        b.HorizontalContentAlignment = HorizontalAlignment.Left;
        b.BorderThickness = new Thickness(0);
        b.Padding = new Thickness(13, 12, 10, 12);
        b.Margin = new Thickness(0, 2, 0, 2);
        b.Background = ColorOf(index == page ? T.Selected : T.Side);
        return b;
    }

    // Vector artwork in logical coordinates so the header stays sharp at all display scales.
    private Viewbox Landscape()
    {
        var canvas = new Canvas { Width = 340, Height = 180, ClipToBounds = true };
        void Shape(string geom, string fill, double opacity = 1)
        {
            canvas.Children.Add(new Path { Data = Geometry.Parse(geom), Fill = ColorOf(fill), Opacity = opacity });
        }
        void Tree(int x, int y, int height, double alpha)
        {
            var p = new Path
            {
                Data = Geometry.Parse("M0,0 L18,39 10,36 25,68 15,64 31,96 3,91 3,106 -3,106 -3,91 -31,96 -15,64 -25,68 -10,36 -18,39 Z"),
                Fill = ColorOf(T.Forest), Opacity = alpha,
                RenderTransform = new ScaleTransform(height / 106.0, height / 106.0)
            };
            Canvas.SetLeft(p, x);
            Canvas.SetTop(p, y);
            canvas.Children.Add(p);
        }
        Shape("M115,92 A76,76 0 1 1 267,92 A76,76 0 1 1 115,92", T.Forest, .08);
        Shape("M0,173 L62,133 96,138 148,96 196,119 261,65 287,81 340,35 340,180 0,180 Z", T.Forest, .13);
        Shape("M15,180 Q95,123 158,142 Q217,154 288,100 L340,89 340,180 Z", T.Forest, .18);
        for (int i = 0; i < 17; i++)
        {
            int h = 22 + (i * 47 % 40);
            Tree(74 + i * 17, 177 - h - Math.Max(0, i - 9) * 6, h, .26);
        }
        Shape("M0,180 Q62,145 158,160 Q254,174 340,108 L340,180 Z", T.Forest, .38);
        Tree(289, 64, 104, .70);
        Tree(325, 32, 126, .80);
        Tree(255, 118, 61, .66);
        Tree(100, 102, 76, .57);
        Tree(64, 132, 50, .44);
        Shape("M183,28 Q204,43 230,46 L230,78 Q230,119 183,142 Q136,119 136,78 L136,46 Q162,43 183,28 Z", T.Green);
        Shape("M183,34 Q204,48 224,51 L224,78 Q224,115 183,135 Z", T.Canvas, .11);
        Shape("M157,81 L164,74 178,87 204,61 211,68 178,101 Z", T.Canvas);
        return new Viewbox { Child = canvas, HorizontalAlignment = HorizontalAlignment.Right, Stretch = Stretch.Uniform,
            VerticalAlignment = VerticalAlignment.Bottom, MaxWidth = 340, IsHitTestVisible = false };
    }
}
