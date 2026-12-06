$ErrorActionPreference = 'Continue'
$outFile = 'C:\Windows\Temp\cap\msaa.txt'
$log = New-Object System.Collections.ArrayList
function L($s) { [void]$log.Add($s) }

Add-Type -AssemblyName Accessibility
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class Acc {
    [DllImport("oleacc.dll")]
    public static extern int AccessibleObjectFromWindow(IntPtr hwnd, uint dwId, ref Guid riid, [MarshalAs(UnmanagedType.Interface)] out object ppvObject);
    [DllImport("oleacc.dll")]
    public static extern int AccessibleChildren(Accessibility.IAccessible paccContainer, int iChildStart, int cChildren, [Out] object[] rgvarChildren, out int pcObtained);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
}
"@ -ReferencedAssemblies 'Accessibility' -ErrorAction Stop

$IID_IAccessible = [Guid]'618736E0-3C3D-11CF-810C-00AA00389B71'

function Get-Acc([IntPtr]$hwnd) {
    $obj = $null
    $hr = [Acc]::AccessibleObjectFromWindow($hwnd, 0xFFFFFFFC, [ref]$IID_IAccessible, [ref]$obj)  # OBJID_CLIENT
    if ($hr -ne 0) { return $null }
    return $obj
}

function Walk($node, [int]$depth, [int]$maxDepth, [ref]$count) {
    if ($depth -gt $maxDepth) { return }
    $cnt = 0
    try { $cnt = $node.accChildCount } catch { return }
    if ($cnt -le 0) { return }
    for ($i = 0; $i -lt $cnt; $i++) {
        $child = $null
        try { $child = $node.get_accChild($i + 1) } catch { }
        if ($child -eq $null) { continue }
        $count.Value++
        $name = ''; $role = ''; $val = ''; $state = ''; $rect = ''
        try { $name = $child.accName(0) } catch {}
        try { $role = $child.accRole(0) } catch {}
        try { $val = $child.accValue(0) } catch {}
        try {
            $st = [int]$child.accState(0)
            $state = $st
        } catch {}
        try {
            $r = $child.accLocation(0,0,0,0)
            if ($r -and $r.Count -eq 4) { $rect = "$($r[0]),$($r[1]),$($r[2])x$($r[3])" }
        } catch {}
        L ("  " * $depth + "[$i] role=$role name=[$name] value=[$val] state=$state rect=$rect")
        Walk $child ($depth + 1) $maxDepth $count
    }
}

$targets = @(
    @{h=394236; name='MAIN'},
    @{h=132088; name='MonitorView'}
)
foreach ($t in $targets) {
    L "=== $($t.name) h=$($t.h) ==="
    $acc = Get-Acc ([IntPtr]$t.h)
    if ($acc -eq $null) { L "  no accessible object"; continue }
    L ("  root name=[" + $acc.accName(0) + "] role=" + $acc.accRole(0) + " children=" + $acc.accChildCount)
    $c = 0
    Walk $acc 1 8 ([ref]$c)
    L "  total nodes=$c"
}

[System.IO.File]::WriteAllText($outFile, ($log -join "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
