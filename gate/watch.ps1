param(
    [string] $TestArguments,
    [int] $Rounds = 5,
    [int] $BudgetSeconds = 1380,
    [int] $QuietSeconds = 120,
    [int] $RoundSeconds = 600
)

$ProgressPreference = 'SilentlyContinue'
$base = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }
$started = Get-Date

function Read-Shared([string] $path) {
    try {
        $stream = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite, Delete')
        $reader = New-Object IO.StreamReader($stream)
        $text = $reader.ReadToEnd()
        $reader.Dispose()
        return $text
    } catch {
        return "unreadable: $($_.Exception.Message)"
    }
}

function Get-Tree([int] $root) {
    $all = Get-CimInstance Win32_Process
    $found = @()
    $next = @($root)
    while ($next.Count -gt 0) {
        $children = @($all | Where-Object { $next -contains $_.ParentProcessId -and $found.ProcessId -notcontains $_.ProcessId })
        $found += $children
        $next = @($children | ForEach-Object { $_.ProcessId })
    }
    return $found
}

function Get-FileLength([string] $path) {
    try {
        $stream = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite, Delete')
        $length = $stream.Length
        $stream.Dispose()
        return $length
    } catch {
        return 0
    }
}

function Get-Progress([string] $folder) {
    $sum = 0
    foreach ($file in Get-ChildItem $folder -Filter '*teamcity*' -File -ErrorAction SilentlyContinue) {
        $sum += Get-FileLength $file.FullName
    }
    return $sum
}

function Show-Hang([int] $root, [string] $folder, [datetime] $since) {
    Write-Output '=== unfinished tests'
    foreach ($file in Get-ChildItem $folder -Filter '*teamcity*' -File) {
        $lines = @((Read-Shared $file.FullName) -split "`n" | Where-Object { $_ -match 'test(Started|Finished|Ignored|Failed)' })
        $last = $lines | Select-Object -Last 1
        if ($last -match 'testStarted|testFailed|testIgnored') {
            Write-Output "$($file.Name):"
            $lines | Select-Object -Last 4 | ForEach-Object { Write-Output "    $($_.Trim())" }
        }
    }

    $tree = Get-Tree $root | Where-Object { $_.Name -match 'php|composer' }
    Write-Output '=== processes'
    foreach ($process in $tree) {
        $before = (Get-Process -Id $process.ProcessId -ErrorAction SilentlyContinue).CPU
        Write-Output "$($process.ProcessId) parent=$($process.ParentProcessId) started=$($process.CreationDate.ToString('HH:mm:ss')) cpu=$before threads=$($process.ThreadCount) $($process.CommandLine)"
    }
    Start-Sleep -Seconds 5
    Write-Output '=== CPU after 5 more seconds'
    foreach ($process in $tree) {
        Write-Output "$($process.ProcessId) cpu=$((Get-Process -Id $process.ProcessId -ErrorAction SilentlyContinue).CPU)"
    }

    Write-Output '=== connections'
    $ids = @($tree | ForEach-Object { $_.ProcessId })
    Get-NetTCPConnection -ErrorAction SilentlyContinue |
        Where-Object { $ids -contains $_.OwningProcess -or ($_.LocalPort -ge 10389 -and $_.LocalPort -lt 12000) } |
        Select-Object -First 60 |
        ForEach-Object { Write-Output "$($_.OwningProcess) $($_.LocalAddress):$($_.LocalPort) $($_.RemoteAddress):$($_.RemotePort) $($_.State)" }

    Write-Output '=== output of the servers'
    Get-ChildItem (php -r 'echo sys_get_temp_dir();') -Filter 'sf_proc_*' -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notmatch 'lock$' -and (Get-FileLength $_.FullName) -gt 0 } |
        Select-Object -First 40 |
        ForEach-Object {
            Write-Output "--- $($_.Name) $(Get-FileLength $_.FullName) bytes"
            (Read-Shared $_.FullName).TrimEnd() -split "`n" | Select-Object -Last 12 | ForEach-Object { Write-Output "    $($_.TrimEnd())" }
        }

    $debugger = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe' -ErrorAction SilentlyContinue
    if ($debugger) {
        Write-Output '=== stacks'
        foreach ($process in $tree | Where-Object { $_.Name -match 'php' }) {
            Write-Output "--- $($process.ProcessId) $($process.CommandLine)"
            & $debugger.FullName -y (Split-Path (Get-Command php).Source) -pv -p $process.ProcessId -c '~*kc 40; qd' 2>&1 |
                Select-Object -Last 90 |
                ForEach-Object { Write-Output "    $_" }
        }
    }
}

for ($round = 1; $round -le $Rounds; $round++) {
    if (((Get-Date) - $started).TotalSeconds -gt $BudgetSeconds) {
        break
    }

    $folder = Join-Path $base "watch-$PID-$round"
    New-Item -ItemType Directory -Force "$folder\work", "$folder\opcache", "$folder\ini" | Out-Null
    Set-Content -Encoding ascii "$folder\ini\opcache.ini" @(
        'opcache.enable_cli=1',
        "opcache.file_cache=$folder\opcache",
        'opcache.file_cache_only=1'
    )
    $env:PHP_INI_SCAN_DIR = "$folder\ini"
    $begin = Get-Date
    $process = Start-Process cmd.exe -NoNewWindow -PassThru -RedirectStandardOutput "$folder\out.log" -RedirectStandardError "$folder\err.log" -ArgumentList "/c composer run-script test-integration -- $TestArguments --log-teamcity $folder\all.txt --tmp-dir $folder\work"
    $null = $process.Handle
    $size = 0
    $changed = Get-Date

    while (-not $process.HasExited) {
        Start-Sleep -Seconds 2
        $now = Get-Progress "$folder\work"
        if ($now -ne $size) {
            $size = $now
            $changed = Get-Date
        }
        $quiet = ((Get-Date) - $changed).TotalSeconds
        $total = ((Get-Date) - $begin).TotalSeconds
        if ($process.HasExited -or ($quiet -lt $QuietSeconds -and $total -lt $RoundSeconds)) {
            continue
        }

        Write-Output "HANG in round $round after $([int] $total) s, quiet for $([int] $quiet) s"
        Show-Hang $process.Id "$folder\work" $begin
        Write-Output '=== output of the tests'
        (Read-Shared "$folder\out.log") -split "`n" | Select-Object -Last 40
        taskkill /T /F /PID $process.Id | Out-Null
        exit 2
    }

    $process.WaitForExit()
    Write-Output "round ${round}: exit $($process.ExitCode) in $([int] ((Get-Date) - $begin).TotalSeconds) s"
    $text = Read-Shared "$folder\out.log"
    $text -split "`n" | Where-Object { $_ -match '^(OK|Tests:|There w|[0-9]+\) )' } | ForEach-Object { Write-Output "    $($_.Trim())" }
    if ($process.ExitCode -ne 0) {
        Write-Output ($text -split "`n" | Select-Object -Last 60)
        Write-Output (Read-Shared "$folder\err.log")
    }
}
