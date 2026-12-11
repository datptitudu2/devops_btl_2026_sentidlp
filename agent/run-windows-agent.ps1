# SentiDLP Windows VM Endpoint Agent (Zero dependencies, pure PowerShell)
param(
    [string]$GatewayUrl = "http://127.0.0.1:18080",
    [string]$Username = "employee",
    [string]$Password = "Employee@DLP2026!",
    [string]$WatchDir = "$env:USERPROFILE\DLP_Watch",
    [switch]$ClearClipboardOnBlock
)

New-Item -ItemType Directory -Force -Path $WatchDir | Out-Null
$HostName = $env:COMPUTERNAME

# Win32 helpers: detect active foreground window + disable CMD QuickEdit so clicking window never freezes Agent
Add-Type @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public class WinHelper {
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, StringBuilder text, int count);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
    [DllImport("kernel32.dll")] public static extern IntPtr GetStdHandle(int nStdHandle);
    [DllImport("kernel32.dll")] public static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);
    [DllImport("kernel32.dll")] public static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);
    public static string GetTitle() {
        IntPtr h = GetForegroundWindow();
        StringBuilder sb = new StringBuilder(256);
        GetWindowText(h, sb, 256);
        return sb.ToString();
    }
    public static uint GetActivePid() {
        IntPtr h = GetForegroundWindow();
        uint pid = 0;
        GetWindowThreadProcessId(h, out pid);
        return pid;
    }
    public static void DisableQuickEdit() {
        IntPtr h = GetStdHandle(-10);
        uint mode;
        if (GetConsoleMode(h, out mode)) {
            mode &= ~0x0040u; // ENABLE_QUICK_EDIT_MODE
            SetConsoleMode(h, mode);
        }
    }
}
"@ -ErrorAction SilentlyContinue
try { [WinHelper]::DisableQuickEdit() } catch {}

function Get-ForensicContext {
    $title = try { [WinHelper]::GetTitle() } catch { "Windows Desktop" }
    if (-not $title) { $title = "Windows Desktop" }
    $procName = "unknown"
    try {
        $pidVal = [WinHelper]::GetActivePid()
        if ($pidVal -gt 0) { $procName = (Get-Process -Id $pidVal -ErrorAction Stop).ProcessName + ".exe" }
    } catch {}
    return @{ Title = $title; Process = $procName; OsUser = $env:USERNAME }
}

function Clear-DlpClipboard {
    for ($i = 0; $i -lt 5; $i++) {
        try {
            Set-Clipboard -Value "[BLOCKED BY SENTIDLP AGENT]" -ErrorAction Stop
            return
        } catch {
            Start-Sleep -Milliseconds 120
        }
    }
}

Write-Host "[SentiDLP Windows Agent] Host=$HostName | Gateway=$GatewayUrl" -ForegroundColor Cyan
Write-Host "[SentiDLP Windows Agent] Watching Folder: $WatchDir & System Clipboard (300ms poll)" -ForegroundColor Cyan

$loginBody = @{ username = $Username; password = $Password } | ConvertTo-Json
$auth = Invoke-RestMethod -Uri "$GatewayUrl/api/auth/login" -Method Post -ContentType "application/json" -Body $loginBody
$token = $auth.access_token
$headers = @{ Authorization = "Bearer $token"; "Content-Type" = "application/json; charset=utf-8" }
Write-Host "[SentiDLP Windows Agent] Authenticated as '$Username'. Monitoring active..." -ForegroundColor Green

$lastClip = ""
$seenFiles = @{}
$tick = 0
Get-ChildItem -Path $WatchDir -File | ForEach-Object { $seenFiles[$_.FullName] = $_.LastWriteTimeUtc }

while ($true) {
    try {
        # 1. Fast Clipboard Monitor (every 300ms)
        $clip = Get-Clipboard -Raw -ErrorAction SilentlyContinue
        if ($clip -and $clip.Trim().Length -ge 12 -and $clip -ne $lastClip -and $clip -ne "[BLOCKED BY SENTIDLP AGENT]") {
            $lastClip = $clip
            $ctx = Get-ForensicContext
            $activeApp = $ctx.Title
            $payload = @{
                content  = "[ENDPOINT:$HostName][OS_USER:$($ctx.OsUser)][PROC:$($ctx.Process)][APP:$activeApp][ACTION:COPY_CLIPBOARD][SOURCE:CLIPBOARD]`n$clip"
                channel  = "endpoint_agent"
                force_ai = $false
            } | ConvertTo-Json -Depth 4
            try {
                $bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($payload)
                $res = Invoke-RestMethod -Uri "$GatewayUrl/api/dlp/inspect" -Method Post -Headers $headers -Body $bodyBytes
                Write-Host "[CLIPBOARD][$activeApp] Action=$($res.action) | Risk=$($res.risk_level) | ML=$($res.ml_analysis.ml_risk_score)/100 | Node=$($res.node_id)"
                if (($res.action -eq "BLOCK" -or $res.action -eq "QUARANTINE") -and $ClearClipboardOnBlock) {
                    Clear-DlpClipboard
                    $lastClip = ""
                    Write-Host "[CLIPBOARD] Blocked sensitive data wiped from Windows Clipboard!" -ForegroundColor Red
                }
            } catch {
                $statusCode = 0
                try { $statusCode = [int]$_.Exception.Response.StatusCode } catch {}
                if ($statusCode -eq 403 -and $ClearClipboardOnBlock) {
                    Clear-DlpClipboard
                    Write-Host "[CLIPBOARD] Subject AUTO-BANNED (HTTP 403) - Fail-Closed clipboard wiped!" -ForegroundColor Red
                } else {
                    Write-Host "[CLIPBOARD] Gateway error ($statusCode): $($_.Exception.Message)" -ForegroundColor Yellow
                }
            }
        }

        # 2. Watched Directory Monitor (every ~1.5s)
        $tick++
        if ($tick % 5 -eq 0) {
            Get-ChildItem -Path $WatchDir -File | Where-Object { $_.Extension -in @(".txt",".md",".csv",".env",".json") } | ForEach-Object {
                $k = $_.FullName
                if (-not $seenFiles.ContainsKey($k) -or $seenFiles[$k] -ne $_.LastWriteTimeUtc) {
                    $seenFiles[$k] = $_.LastWriteTimeUtc
                    $txt = Get-Content -Path $k -Raw -ErrorAction SilentlyContinue
                    if ($txt -and $txt.Trim().Length -gt 0) {
                        $ctx = Get-ForensicContext
                        $payload = @{
                            content  = "[ENDPOINT:$HostName][OS_USER:$($ctx.OsUser)][PROC:$($ctx.Process)][APP:$($ctx.Title)][ACTION:FILE_CREATED_OR_MODIFIED][FILE:$k]`n$txt"
                            channel  = "endpoint_agent"
                            force_ai = $true
                        } | ConvertTo-Json -Depth 4
                        try {
                            $bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($payload)
                            $res = Invoke-RestMethod -Uri "$GatewayUrl/api/dlp/inspect" -Method Post -Headers $headers -Body $bodyBytes
                            Write-Host "[FILE:$($_.Name)] Action=$($res.action) | Risk=$($res.risk_level) | ML=$($res.ml_analysis.ml_risk_score)/100 | Trace=$($res.trace_id)"
                            if ($res.action -in @("BLOCK", "QUARANTINE")) {
                                $qTarget = Join-Path $QuarantineDir ("$($_.Name).$($res.event_id).quarantined")
                                Move-Item -Path $k -Destination $qTarget -Force -ErrorAction SilentlyContinue
                                Set-Content -Path "$k.BLOCKED.txt" -Value "FILE QUARANTINED BY SENTIDLP`nTrace ID: $($res.trace_id)`nAction: $($res.action) ($($res.risk_level))`nReason: $($res.ai_reason)" -Encoding UTF8
                                Write-Host "[FILE:$($_.Name)] Quarantined locally to $qTarget" -ForegroundColor Red
                            }
                        } catch {
                            Write-Host "[FILE:$($_.Name)] Inspection skipped: $($_.Exception.Message)" -ForegroundColor Yellow
                        }
                    }
                }
            }
        }
    } catch {
        Write-Host "[Agent] Warning: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    Start-Sleep -Milliseconds 300
}
