<#
    Install-DotNetSecurityUpdate.ps1  (v2)

    Installs the December 2026 .NET Framework security update (CVE-2026-142748) from
    Windows Update when it is missing. Safe to assign to every PC: a PC that already
    has the update exits straight away.

    The update has a different KB number per Windows 11 version, so all three are covered:
      KB5137282 = Windows 11 24H2 and 25H2
      KB5137297 = Windows 11 26H1
      KB5137299 = Windows 11 26H2

    It does NOT remove or delete anything, and it does NOT restart the PC.
    The fix is only complete after the PC restarts.

    Run as SYSTEM in 64-bit PowerShell (Intune platform script).
    Log: C:\ProgramData\Install-DotNetSecurityUpdate.log
    Exit codes: 0 = installed, already present, or waiting for a restart
                1 = not installed (the log says why)
#>

$kbs     = @('KB5137282', 'KB5137297', 'KB5137299')
$pattern = ($kbs -join '|')
$log     = Join-Path $env:ProgramData 'Install-DotNetSecurityUpdate.log'

Start-Transcript -Path $log -Append | Out-Null

try {
    # 1. Already installed?
    $hot = Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $kbs -contains $_.HotFixID }
    if ($hot) {
        Write-Output "$($hot[0].HotFixID) is already installed."
        exit 0
    }

    $session  = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()

    # 2. Installed earlier and waiting for a restart? (Update history: operation 1 = install,
    #    result 1 = in progress / restart pending, result 2 = succeeded.)
    $historyCount = $searcher.GetTotalHistoryCount()
    if ($historyCount -gt 0) {
        $done = $searcher.QueryHistory(0, $historyCount) |
            Where-Object { $_.Title -match $pattern -and $_.Operation -eq 1 -and ($_.ResultCode -eq 1 -or $_.ResultCode -eq 2) }
        if ($done) {
            Write-Output "Update history shows the update was already installed: $(@($done)[0].Title)"
            Write-Output 'If the scanner still flags this PC, it needs a restart.'
            exit 0
        }
    }

    # 3. Ask Windows Update what is available for this PC.
    Write-Output "Searching Windows Update for $pattern ..."
    $found = $searcher.Search("IsInstalled=0 and Type='Software'")

    $toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($update in $found.Updates) {
        if ($update.Title -match $pattern) {
            if (-not $update.EulaAccepted) { $update.AcceptEula() }
            [void]$toInstall.Add($update)
            Write-Output "Found: $($update.Title)"
        }
    }

    if ($toInstall.Count -eq 0) {
        Write-Output 'The update is not being offered to this PC.'
        Write-Output 'Check the Windows version, that the release is approved in Intune, and that the PC has synced.'
        exit 1
    }

    # 4. Download.
    Write-Output 'Downloading ...'
    $downloader = $session.CreateUpdateDownloader()
    $downloader.Updates = $toInstall
    $download = $downloader.Download()
    Write-Output "Download result code: $($download.ResultCode)"

    # 5. Install.
    Write-Output 'Installing ...'
    $installer = $session.CreateUpdateInstaller()
    $installer.Updates = $toInstall
    $install = $installer.Install()

    # Result codes: 2 = succeeded, 3 = succeeded with errors, 4 = failed, 5 = aborted
    Write-Output "Install result code: $($install.ResultCode)"
    Write-Output "Restart required: $($install.RebootRequired)"

    if ($install.ResultCode -eq 2 -or $install.ResultCode -eq 3) {
        exit 0
    }
    else {
        exit 1
    }
}
catch {
    Write-Output "Error: $($_.Exception.Message)"
    exit 1
}
finally {
    Stop-Transcript | Out-Null
}
