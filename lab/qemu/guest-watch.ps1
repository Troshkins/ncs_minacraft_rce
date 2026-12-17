param([int]$GamePid)
$ErrorActionPreference = 'Continue'
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class U {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X, Y; }
  [StructLayout(LayoutKind.Sequential)] public struct PBI { public uint Reserved1; public IntPtr PebBaseAddress; public IntPtr Reserved2a; public IntPtr Reserved2b; public IntPtr UniqueProcessId; public IntPtr InheritedFromUniqueProcessId; }
  [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr h, ref POINT p);
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint dx, uint dy, uint d, UIntPtr e);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("ntdll.dll")] public static extern int NtQueryInformationProcess(IntPtr h, int c, ref PBI pbi, int len, out int ret);
  [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
  [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
  public static int ParentOf(int pid) {
    IntPtr h = OpenProcess(0x1000, false, pid);
    if (h == IntPtr.Zero) return -1;
    PBI pbi = new PBI();
    int ret;
    int st = NtQueryInformationProcess(h, 0, ref pbi, Marshal.SizeOf(pbi), out ret);
    CloseHandle(h);
    return st == 0 ? pbi.InheritedFromUniqueProcessId.ToInt32() : -2;
  }
}
"@

$status = 'C:\lab\work\play-status.txt'
function Note($m) {
    Add-Content -Path $status -Value ("{0:o} {1}" -f (Get-Date), $m)
}
function Click($x, $y) {
    [void][U]::SetCursorPos($x, $y)
    Start-Sleep -Milliseconds 150
    [U]::mouse_event(2, 0, 0, 0, [UIntPtr]::Zero)
    [U]::mouse_event(4, 0, 0, 0, [UIntPtr]::Zero)
}
function Save-Screen($path) {
    $bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $bmp = New-Object System.Drawing.Bitmap $bounds.Width, $bounds.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($bounds.X, $bounds.Y, 0, 0, $bmp.Size)
    $g.Dispose()
    $bmp.Save($path, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
}

$game = Get-Process -Id $GamePid -ErrorAction SilentlyContinue
Note ("watching game pid {0}" -f $GamePid)
$seen = @{}
$clicks = 0
$lastProbe = [Diagnostics.Stopwatch]::StartNew()
$clock = [Diagnostics.Stopwatch]::StartNew()
# The network discovery prompt of the first logon sits on the right of the desktop: answer No.
Click 1514 370
Start-Sleep -Milliseconds 1500
while ($game -and -not $game.HasExited) {
    foreach ($p in @(Get-Process -Name calc, CalculatorApp -ErrorAction SilentlyContinue)) {
        if (-not $seen.ContainsKey($p.Id)) {
            $seen[$p.Id] = $true
            $parent = [U]::ParentOf($p.Id)
            Note ("CALCULATOR {0} pid={1} parent={2}" -f $p.ProcessName, $p.Id, $parent)
        }
    }
    if ($clicks -lt 30 -and $lastProbe.ElapsedMilliseconds -ge 2000) {
        $lastProbe.Restart()
        $game.Refresh()
        $h = $game.MainWindowHandle
        if ($h -ne [IntPtr]::Zero) {
            $r = New-Object U+RECT
            [void][U]::GetClientRect($h, [ref]$r)
            $w = $r.Right
            $hh = $r.Bottom
            $o = New-Object U+POINT
            [void][U]::ClientToScreen($h, [ref]$o)
            $fits = ($w -ge 320) -and ($hh -ge 180) -and ($o.X -ge 0) -and ($o.Y -ge 0)
            if ($fits) {
                $bmp = New-Object System.Drawing.Bitmap $w, $hh
                $g = [System.Drawing.Graphics]::FromImage($bmp)
                $g.CopyFromScreen($o.X, $o.Y, 0, 0, $bmp.Size)
                $g.Dispose()
                $c1 = $bmp.GetPixel([int](95 * $w / 1280), [int](395 * $hh / 720))
                $c2 = $bmp.GetPixel([int](480 * $w / 1280), [int](660 * $hh / 720))
                $bmp.Dispose()
                $dark = [Math]::Max($c1.R, [Math]::Max($c1.G, $c1.B)) -lt 48
                $gray = ($c2.R -ge 80) -and ($c2.R -le 215)
                $neutral = ([Math]::Max($c2.R, [Math]::Max($c2.G, $c2.B)) - [Math]::Min($c2.R, [Math]::Min($c2.G, $c2.B))) -lt 14
                if ($dark -and $gray -and $neutral) {
                    [void][U]::SetForegroundWindow($h)
                    Start-Sleep -Milliseconds 300
                    Click ($o.X + [int](640 * $w / 1280)) ($o.Y + [int](672 * $hh / 720))
                    $clicks++
                    Note ("welcome dialog: window at {0},{1} size {2}x{3}, clicked Continue ({4})" -f $o.X, $o.Y, $w, $hh, $clicks)
                    Start-Sleep -Milliseconds 3000
                }
            }
        }
    }
    Start-Sleep -Milliseconds 250
}
if ($game) {
    $code = $game.ExitCode
    Note ("game exited with code {0} after {1} s" -f $code, [int]$clock.Elapsed.TotalSeconds)
}
Start-Sleep -Seconds 4
foreach ($p in @(Get-Process -Name calc, CalculatorApp -ErrorAction SilentlyContinue)) {
    Note ("calculator process {0} pid={1} parent={2}" -f $p.ProcessName, $p.Id, [U]::ParentOf($p.Id))
}
Save-Screen 'C:\lab\work\after.png'
Note "watch finished"
Get-Content -Path $status
