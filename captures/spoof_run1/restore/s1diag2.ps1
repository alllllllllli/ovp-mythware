$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\s1diag2.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start pid=$PID" | Out-File $log -Encoding UTF8
$me = Get-Process -Id $PID
W ("user=" + [Environment]::UserName + " sess=" + $me.SessionId)

# 1) screenshot
try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing -ErrorAction Stop
    $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
    W ("vscreen=" + $b.Width + "x" + $b.Height + " @" + $b.X + "," + $b.Y)
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
    $bmp.Save('C:\Windows\Temp\cap\now.png', [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    W ("png=" + (Get-Item 'C:\Windows\Temp\cap\now.png').Length)
} catch { W ('CAPTURE ERR: ' + $_.Exception.Message) }

# 2) teacher process
Get-Process TeacherMain -ErrorAction SilentlyContinue | ForEach-Object {
    W ("TEACHER pid={0} sess={1} resp={2} start={3} ws={4}MB mwh=0x{5:X} title=[{6}]" -f $_.Id, $_.SessionId, $_.Responding, $_.StartTime.ToString('MM-dd HH:mm:ss'), [int]($_.WorkingSet64 / 1MB), $_.MainWindowHandle.ToInt64(), $_.MainWindowTitle)
}

# 3) all visible windows in this session via UI Automation (no runtime compilation)
try {
    Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes -ErrorAction Stop
    W 'uia ok'
    $root = [System.Windows.Automation.AutomationElement]::RootElement
    $cond = [System.Windows.Automation.Condition]::TrueCondition
    $kids = $root.FindAll([System.Windows.Automation.TreeScope]::Children, $cond)
    W ('top windows=' + $kids.Count)
    foreach ($e in $kids) {
        try {
            $p = $e.Current
            $r = $p.BoundingRectangle
            W ("WND name=[{0}] class=[{1}] pid={2} offscreen={3} rect={4},{5},{6},{7}" -f $p.Name, $p.ClassName, $p.ProcessId, $p.IsOffscreen, [int]$r.X, [int]$r.Y, [int]$r.Width, [int]$r.Height)
        } catch { W ('WND ERR ' + $_.Exception.Message) }
    }
} catch { W ('UIA ERR: ' + $_.Exception.Message) }

# 4) processes with windows
Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $me.SessionId -and $_.MainWindowHandle -ne 0 } |
    ForEach-Object { W ("PROC pid={0} name={1} title=[{2}]" -f $_.Id, $_.ProcessName, $_.MainWindowTitle) }
W 'done'
