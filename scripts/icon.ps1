# Original geometric pine emblem. Rebuild with PowerShell on Windows.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$icon = [IO.BinaryWriter]::new([IO.File]::Create((Join-Path $PSScriptRoot '../src/Kedr/kedr.ico')))
$sizes = 16,24,32,48,64,128,256
$icon.Write([uint16]0)
$icon.Write([uint16]1)
$icon.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
$icons = @()
foreach ($size in $sizes) {
    $img = [Drawing.Bitmap]::new($size, $size)
    $g = [Drawing.Graphics]::FromImage($img)
    $g.SmoothingMode = 'AntiAlias'
    $g.ScaleTransform($size / 100, $size / 100)
    $b = [Drawing.SolidBrush]::new([Drawing.ColorTranslator]::FromHtml('#0A8269'))
    $path = [Drawing.Drawing2D.GraphicsPath]::new()
    $path.AddArc(1,1,44,44,180,90)
    $path.AddArc(55,1,44,44,270,90)
    $path.AddArc(55,55,44,44,0,90)
    $path.AddArc(1,55,44,44,90,90)
    $path.CloseFigure()
    $g.FillPath($b,$path)
    $points = '50,12','73,43','63,43','81,68','56,68','56,84','44,84','44,68','19,68','37,43','27,43'
    $g.FillPolygon([Drawing.Brushes]::White,[Drawing.Point[]]($points | ForEach-Object { [Drawing.Point]::new([int]$_.Split(',')[0],[int]$_.Split(',')[1]) }))
    $bytes = [IO.MemoryStream]::new()
    $img.Save($bytes,[Drawing.Imaging.ImageFormat]::Png)
    $icon.Write([byte]($size%256))
    $icon.Write([byte]($size%256))
    $icon.Write([uint16]0)
    $icon.Write([uint16]1)
    $icon.Write([uint16]32)
    $icon.Write([int]$bytes.Length)
    $icon.Write([int]$offset)
    $offset += $bytes.Length
    $icons += ,$bytes.ToArray()
    $g.Dispose()
    $path.Dispose()
    $img.Dispose()
    $b.Dispose()
    $bytes.Dispose()
}
foreach ($bytes in $icons) { $icon.Write([byte[]]$bytes) }
$icon.Dispose()
