$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\s1click.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start pid=$PID" | Out-File $log -Encoding UTF8
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms, System.Drawing -ErrorAction Stop
$AE = [System.Windows.Automation.AutomationElement]
$TS = [System.Windows.Automation.TreeScope]
$root = $AE::RootElement

function Shot($path) {
    try {
        $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
        $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
        $bmp.Save($path, [System.Drawing.Imaging.ImageFormat]::Png)
        $g.Dispose(); $bmp.Dispose()
        W ("shot $path bytes=" + (Get-Item $path).Length)
    } catch { W ('shot ERR ' + $_.Exception.Message) }
}
function DumpWindows($tag) {
    $kids = $root.FindAll($TS::Children, [System.Windows.Automation.Condition]::TrueCondition)
    W ("$tag top windows=" + $kids.Count)
    foreach ($e in $kids) {
        try {
            $p = $e.Current
            $r = $p.BoundingRectangle
            W ("$tag WND name=[{0}] class=[{1}] pid={2} off={3} rect={4},{5},{6},{7}" -f $p.Name, $p.ClassName, $p.ProcessId, $p.IsOffscreen, [int]$r.X, [int]$r.Y, [int]$r.Width, [int]$r.Height)
        } catch { W "$tag WND ERR $($_.Exception.Message)" }
    }
}

DumpWindows 'BEFORE'
Shot 'C:\Windows\Temp\cap\now_before.png'

$cond = New-Object System.Windows.Automation.PropertyCondition($AE::NameProperty, '确定')
$btns = $root.FindAll($TS::Descendants, $cond)
W ('确定 buttons=' + $btns.Count)
foreach ($b in $btns) {
    try {
        $p = $b.Current
        $r = $p.BoundingRectangle
        W ("BTN name={0} class={1} pid={2} enabled={3} rect={4},{5},{6},{7}" -f $p.Name, $p.ClassName, $p.ProcessId, $p.IsEnabled, [int]$r.X, [int]$r.Y, [int]$r.Width, [int]$r.Height)
        $ip = $b.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
        $ip.Invoke()
        W 'INVOKED 确定'
    } catch { W ('BTN ERR ' + $_.Exception.Message) }
}

Start-Sleep -Seconds 5
DumpWindows 'AFTER'
Shot 'C:\Windows\Temp\cap\now.png'
W 'done'
