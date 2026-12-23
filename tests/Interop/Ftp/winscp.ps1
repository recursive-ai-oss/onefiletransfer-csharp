# Drives WinSCP, as a black box, through its scripting interface (winscp.com) against FtpServer over FTPS, explicit and
# implicit, on loopback (../Ftp/LocalShare.cs): password login, listing, transfers, names, times, renaming and deleting,
# paths that climb out of the user's root, refused logins and plaintext FTP, resuming after a dropped network, and the same
# file operations with the files in memory. WinSCP is given the certificate's fingerprint, so no certificate store is
# touched. Its settings and logs stay in the work directory; the registry is not used.
#
#   powershell -ExecutionPolicy Bypass -File tests\Interop\Ftp\winscp.ps1 -Driver <Interop.Ftp.dll> -WinScp <dir> -Work <dir>
#
# <Interop.Ftp.dll> is tests/Interop/Ftp built; <dir> is what tools\fetch-winscp.cmd printed. Needs dotnet.
param(
    [Parameter(Mandatory = $true)] [string] $Driver,
    [Parameter(Mandatory = $true)] [string] $WinScp,
    [Parameter(Mandatory = $true)] [string] $Work,
    [int] $LargeMegabytes = 200,
    [int] $ResumeMegabytes = 120
)
$ErrorActionPreference = 'Stop'
$script:failures = 0

function Check([string] $what, [scriptblock] $test) {
    $detail = ''
    try { $passed = [bool](& $test) } catch { $passed = $false; $detail = " : $($_.Exception.Message.Trim())" }
    if ($passed) { Write-Output "ok   $what" } else { Write-Output "FAIL $what$detail"; $script:failures++ }
}

function Hash([string] $path) { if (Test-Path -LiteralPath $path) { (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash } else { "missing $path" } }

$random = New-Object Random
function NewFile([string] $path, [long] $length) {
    $buffer = New-Object byte[] 1048576
    $stream = [IO.File]::Create($path)
    try {
        while ($length -gt 0) {
            $random.NextBytes($buffer)
            $count = [int][Math]::Min($length, $buffer.Length)
            $stream.Write($buffer, 0, $count)
            $length -= $count
        }
    } finally { $stream.Dispose() }
}

function Tree([string] $root) {
    if (-not (Test-Path -LiteralPath $root)) { return '' }
    $full = (Resolve-Path -LiteralPath $root).Path
    (Get-ChildItem -LiteralPath $full -Recurse -Force | ForEach-Object {
        $name = $_.FullName.Substring($full.Length + 1).Replace('\', '/')
        if ($_.PSIsContainer) { "$name/" } else { "$name $(Hash $_.FullName)" }
    } | Sort-Object) -join "`n"
}

function Fresh([string] $path) {
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
    New-Item -ItemType Directory -Force $path | Out-Null
}

if (Test-Path 'HKCU:\Software\Martin Prikryl') { throw 'WinSCP already has settings in the registry of this user.' }
$seed = Join-Path $env:APPDATA 'winscp.rnd'
$seedBefore = Test-Path -LiteralPath $seed

New-Item -ItemType Directory -Force $Work | Out-Null
$Work = (Resolve-Path -LiteralPath $Work).Path
$winscpCom = Join-Path (Resolve-Path -LiteralPath $WinScp).Path 'WinSCP.com'
$server = Join-Path $Work 'server'
$local = Join-Path $Work 'local'
$logs = Join-Path $Work 'logs'
foreach ($directory in $server, $local, $logs) { Fresh $directory }
$files = Join-Path $server 'files'
$data = Join-Path $files 'alice'
$ini = Join-Path $Work 'winscp.ini'
if (Test-Path -LiteralPath $ini) { Remove-Item -LiteralPath $ini }

$password = [guid]::NewGuid().ToString('N')
$env:PEER_PASSWORD = $password
$script:process = $null
$script:values = $null

# Ten ports in a row that are free on both addresses the passive ports are announced and served on.
function FreePorts {
    while ($true) {
        $first = $random.Next(20000, 40000)
        $held = @()
        try {
            foreach ($port in $first..($first + 9)) {
                foreach ($address in '127.0.0.1', '127.0.0.2') {
                    $listener = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Parse($address)), $port
                    $listener.Start()
                    $held += $listener
                }
            }
            return $first
        } catch {
        } finally { $held | ForEach-Object { $_.Stop() } }
    }
}

function StartServer([string] $label, [string[]] $options) {
    $ready = Join-Path $server 'server.env'
    if (Test-Path -LiteralPath $ready) { Remove-Item -LiteralPath $ready }
    $arguments = @("`"$Driver`"", '--share', "`"$server`"") + $options
    $script:process = Start-Process dotnet -PassThru -WindowStyle Hidden -ArgumentList $arguments `
        -RedirectStandardOutput (Join-Path $logs "$label.out") -RedirectStandardError (Join-Path $logs "$label.err")
    for ($i = 0; $i -lt 150 -and -not (Test-Path -LiteralPath $ready); $i++) { Start-Sleep -Milliseconds 200 }
    $script:values = Get-Content -LiteralPath $ready | ConvertFrom-StringData
    $script:serverLog = Join-Path $logs "$label.out"
}

function StopServer {
    if ($script:process -and -not $script:process.HasExited) { Stop-Process -Id $script:process.Id; $script:process.WaitForExit() }
}

function ServerLog { (Get-Content -LiteralPath $script:serverLog -Encoding UTF8) -join "`n" }

# The open command, for explicit or implicit FTPS, or through the relay that can drop the network.
function Open([string] $mode = 'explicit', [string] $secret = $password, [string] $fingerprint = '') {
    if (-not $fingerprint) { $fingerprint = $script:values.FINGERPRINT }
    $at = switch ($mode) {
        'implicit' { "127.0.0.1:$($script:values.IMPLICIT_PORT)" }
        'relay' { "127.0.0.2:$($script:values.RELAY_PORT)" }
        default { "127.0.0.1:$($script:values.PORT)" }
    }
    $security = if ($mode -eq 'implicit') { '-implicit' } else { '-explicit' }
    "open ftps://alice:$secret@$at/ $security -passive=on -timeout=60 -certificate=`"$fingerprint`""
}

# Runs a script in WinSCP; the exit code is returned and everything it printed is in $script:output.
function Run([string] $name, [string[]] $commands, [string[]] $options = @()) {
    $file = Join-Path $logs "$name.txt"
    [IO.File]::WriteAllLines($file, [string[]](@('option batch abort', 'option confirm off') + $commands + 'exit'), (New-Object Text.UTF8Encoding $true))
    $all = @("/ini=$ini", "/script=$file", "/log=$(Join-Path $logs "$name.log")", '/rawconfig', "Interface\RandomSeedFile=$(Join-Path $Work 'winscp.rnd')") + $options
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $script:output = (& $winscpCom @all 2>&1 | ForEach-Object { "$_" }) -join "`n"
    $code = $LASTEXITCODE
    $ErrorActionPreference = $previous
    [IO.File]::WriteAllText((Join-Path $logs "$name.out"), $script:output)
    return $code
}

function SessionLog([string] $name) { Get-Content -LiteralPath (Join-Path $logs "$name.log") -Raw -Encoding UTF8 }

$e = [char]0x00E9
$cyrillic = -join ([char]0x0444, [char]0x0430, [char]0x0439, [char]0x043B)
$names = @('plain.txt', 'two words.txt', "caf$e $cyrillic.bin", "it's a+b & c;d [1].txt", ([string][char]0x65E5 + [char]0x672C + '.dat'))
$folder = "dir with space $e"
$when = [datetime]::SpecifyKind([datetime]'2020-03-04T05:06:07', 'Utc')

# The lines of a session log that show protection of the control and data connections.
function Protected([string] $name) {
    $log = SessionLog $name
    $log -match 'PROT P' -and $log -notmatch 'PROT C' -and $log -match 'TLS'
}

# Upload, list, download, overwrite, times, rename and delete.
function Battery([string] $mode) {
    Fresh $data
    $from = Join-Path $local "$mode-from"
    $back = Join-Path $local "$mode-back"
    Fresh $from
    Fresh $back
    New-Item -ItemType Directory (Join-Path $from $folder) | Out-Null
    $i = 0
    foreach ($n in $names) {
        $path = Join-Path (Join-Path $from $folder) $n
        NewFile $path (1000 + 150000 * $i)
        [IO.File]::SetLastWriteTimeUtc($path, $when)
        $i++
    }
    $code = Run "$mode-1-up" @((Open $mode), "lcd `"$from`"", "put `"$folder`"", "ls `"$folder`"", "stat `"$folder/plain.txt`"")
    Check "$mode password login, upload of a folder, listing and stat" { $code -eq 0 -and $script:output -match 'two words\.txt' }
    Check "$mode control and data connections are protected (PROT P)" { Protected "$mode-1-up" }
    Check "$mode stored names and content match" { (Tree $data) -eq (Tree $from) }
    Check "$mode stored files keep their modification time" {
        @(Get-ChildItem -LiteralPath (Join-Path $data $folder) | Where-Object { [Math]::Abs(($_.LastWriteTimeUtc - $when).TotalSeconds) -ge 1 }).Count -eq 0 }

    $code = Run "$mode-2-down" @((Open $mode), "lcd `"$back`"", "get `"$folder`"")
    Check "$mode download of the folder matches, times included" {
        $code -eq 0 -and (Tree $back) -eq (Tree $from) -and
        @(Get-ChildItem -LiteralPath (Join-Path $back $folder) | Where-Object { [Math]::Abs(($_.LastWriteTimeUtc - $when).TotalSeconds) -ge 1 }).Count -eq 0 }

    foreach ($n in $names) { NewFile (Join-Path (Join-Path $from $folder) $n) 220000 }
    $code = Run "$mode-3-over" @((Open $mode), "lcd `"$from`"", "put `"$folder`"")
    Check "$mode overwriting every file" { $code -eq 0 -and (Tree $data) -eq (Tree $from) }

    $code = Run "$mode-4-manage" @(
        (Open $mode),
        'mkdir made',
        "mkdir `"made/inner $cyrillic`"",
        "mv `"$folder/two words.txt`" `"made/renamed $e.txt`"",
        "mv `"$folder`" moved",
        'rm moved/plain.txt')
    Check "$mode create, rename a file and a folder, delete a file" {
        $code -eq 0 -and (Test-Path -LiteralPath (Join-Path $data "made\inner $cyrillic")) -and
        (Test-Path -LiteralPath (Join-Path $data "made\renamed $e.txt")) -and -not (Test-Path -LiteralPath (Join-Path $data $folder)) -and
        -not (Test-Path -LiteralPath (Join-Path $data 'moved\plain.txt')) -and @(Get-ChildItem -LiteralPath (Join-Path $data 'moved')).Count -eq 3 }

    $code = Run "$mode-5-delete" @((Open $mode), "rmdir `"made/inner $cyrillic`"", 'rm made', 'rm moved', 'ls')
    Check "$mode delete an empty folder and two with files" { $code -eq 0 -and (Tree $data) -eq '' }
}

try {
    $passive = FreePorts
    StartServer 'server-disk' @('--passive', "$passive")
    Battery 'explicit'
    Battery 'implicit'

    # Paths that climb out of the user's root. They are sent as raw commands, since a client may resolve ".." itself.
    Fresh $data
    $outside = Join-Path $files 'outside.txt'
    [IO.File]::WriteAllText($outside, "not this user's")
    $kept = Hash $outside
    $i = 0
    foreach ($command in 'SIZE ../outside.txt', 'DELE ../outside.txt', 'DELE ..\outside.txt', 'DELE /../outside.txt', 'RNFR ../outside.txt', 'CWD ..', 'MKD ../made-outside') {
        $i++
        $code = Run "escape-$i" @((Open), "call $command")
        $reply = [regex]::Match((SessionLog "escape-$i"), '(?m)^<.*? (5\d\d .*)$').Groups[1].Value.Trim()
        Check "refused: $command ($reply)" {
            $code -ne 0 -and $reply -and (Hash $outside) -eq $kept -and -not (Test-Path -LiteralPath (Join-Path $files 'made-outside')) }
    }
    $code = Run 'escape-get' @((Open), "get ../outside.txt `"$(Join-Path $local 'stolen.txt')`"")
    # WinSCP resolves ".." itself here and asks for the user's root instead, so it exits 0 whatever it finds there.
    Check 'get ../outside.txt does not fetch the file beside the root' {
        @(Get-ChildItem -LiteralPath $local -Recurse -Force | Where-Object { -not $_.PSIsContainer -and (Hash $_.FullName) -eq $kept }).Count -eq 0 }
    $small = Join-Path $local 'small.txt'
    NewFile $small 1000
    $code = Run 'escape-put' @((Open), "put `"$small`" ../outside.txt")
    Check 'refused or kept inside the root: put ../outside.txt' { (Hash $outside) -eq $kept }
    Write-Output "note put ../outside.txt ended with exit $code; in the root now: $((Get-ChildItem -LiteralPath $data -Recurse | ForEach-Object { $_.Name }) -join ', ')"

    Fresh $data
    $code = Run 'login-wrong' @((Open -secret 'not-the-password'), 'ls')
    Check 'refused: a wrong password' { $code -ne 0 -and (SessionLog 'login-wrong') -match '530 ' }
    $code = Run 'certificate-wrong' @((Open -fingerprint ((@('00') * 32) -join ':')), 'ls')
    Check 'refused by WinSCP: a certificate that does not have the given fingerprint' { $code -ne 0 }
    $code = Run 'plaintext' @("open ftp://alice:$password@127.0.0.1:$($script:values.PORT)/ -timeout=60", 'ls')
    Check 'refused: plaintext FTP, by default (530)' { $code -ne 0 -and (SessionLog 'plaintext') -match '530 ' }

    # A large file both ways.
    $large = Join-Path $local 'large.bin'
    NewFile $large ($LargeMegabytes * 1MB)
    $sent = Hash $large
    $code = Run 'large-up' @((Open), "put `"$large`"")
    Check "large: $LargeMegabytes MiB up" { $code -eq 0 -and (Hash (Join-Path $data 'large.bin')) -eq $sent }
    Remove-Item -LiteralPath $large
    $code = Run 'large-down' @((Open), "get large.bin `"$large`"")
    Check "large: $LargeMegabytes MiB down" { $code -eq 0 -and (Hash $large) -eq $sent }
    Remove-Item -LiteralPath $large, (Join-Path $data 'large.bin')

    # Resume after the network drops. WinSCP 6.7.2's scripting does not carry an FTP upload on: "put -resume", and its own
    # retry after reconnecting, list the length the server kept and then send the file from the start with STOR (observed;
    # its resume choice is in the window's overwrite dialog only). A download is carried on both ways.
    $big = Join-Path $local 'big.bin'
    $stored = Join-Path $data 'big.bin'
    $cut = Join-Path $server 'cut'
    $half = [long]($ResumeMegabytes * 1MB / 2)
    NewFile $big ($ResumeMegabytes * 1MB)
    $first = Hash $big
    # WinSCP keeps a raw setting in its INI file, so each run says whether it reconnects.
    $giveUp = 'Interface\SessionReopenAuto=0'
    $reconnect = 'Interface\SessionReopenAuto=5000'
    $once = @((Open 'relay'))
    # A command WinSCP sent that carries a transfer on.
    $carriedOn = '(?m)^> .*(APPE |REST [1-9])'

    [IO.File]::WriteAllText($cut, "up $half")
    $code = Run 'resume-1-cut' ($once + "put `"$big`"") $giveUp
    Check 'resume: a cut upload fails and nothing is visible' { $code -ne 0 -and -not (Test-Path -LiteralPath $cut) -and -not (Test-Path -LiteralPath $stored) }
    Start-Sleep -Seconds 2
    $code = Run 'resume-2-again' ($once + "put -resume `"$big`"") $giveUp
    Check 'resume: sending a cut upload again stores the file' { $code -eq 0 -and (Hash $stored) -eq $first }

    NewFile $big ($ResumeMegabytes * 1MB)
    $second = Hash $big
    [IO.File]::WriteAllText($cut, "up $half")
    $code = Run 'resume-3-cut-over' ($once + "put `"$big`"") $giveUp
    Check 'resume: a cut upload over a file leaves the old file' { $code -ne 0 -and (Hash $stored) -eq $first }
    Start-Sleep -Seconds 2
    $code = Run 'resume-4-again' ($once + "put `"$big`"") $giveUp
    Check 'resume: sending it again replaces the file' { $code -eq 0 -and (Hash $stored) -eq $second }

    Remove-Item -LiteralPath $stored
    NewFile $big ($ResumeMegabytes * 1MB)
    $third = Hash $big
    [IO.File]::WriteAllText($cut, "up $half")
    $code = Run 'resume-5-auto-new' ($once + "put `"$big`"") $reconnect
    Check 'resume: WinSCP reconnects by itself and finishes the upload of a new file' {
        $code -eq 0 -and -not (Test-Path -LiteralPath $cut) -and (Hash $stored) -eq $third }

    NewFile $big ($ResumeMegabytes * 1MB)
    $fourth = Hash $big
    [IO.File]::WriteAllText($cut, "up $half")
    $code = Run 'resume-6-auto-over' ($once + "put `"$big`"") $reconnect
    Check 'resume: WinSCP reconnects by itself and finishes an upload over a file' {
        $code -eq 0 -and -not (Test-Path -LiteralPath $cut) -and (Hash $stored) -eq $fourth }
    foreach ($run in 'resume-2-again', 'resume-5-auto-new', 'resume-6-auto-over') {
        $how = if ((SessionLog $run) -match $carriedOn) { 'carried the upload on' } else { 'sent the file from the start' }
        Write-Output "note ${run}: WinSCP $how"
    }

    $down = Join-Path $local 'down'
    $fetched = Join-Path $down 'big.bin'
    Fresh $down
    [IO.File]::WriteAllText($cut, "down $half")
    $code = Run 'resume-7-cut-down' ($once + "get big.bin `"$down\`"") $giveUp
    Check 'resume: a cut download fails and leaves a part' {
        $code -ne 0 -and -not (Test-Path -LiteralPath $cut) -and (Test-Path -LiteralPath $fetched) -and (Get-Item -LiteralPath $fetched).Length -lt $ResumeMegabytes * 1MB }
    $code = Run 'resume-8-again' ($once + "get -resume big.bin `"$down\`"") $giveUp
    Check 'resume: the download is carried on, content matches' { $code -eq 0 -and (SessionLog 'resume-8-again') -match $carriedOn -and (Hash $fetched) -eq $fourth }

    Fresh $down
    [IO.File]::WriteAllText($cut, "down $half")
    $code = Run 'resume-9-auto-down' ($once + "get big.bin `"$down\`"") $reconnect
    Check 'resume: WinSCP reconnects and carries the download on' {
        $code -eq 0 -and -not (Test-Path -LiteralPath $cut) -and (SessionLog 'resume-9-auto-down') -match $carriedOn -and (Hash $fetched) -eq $fourth }

    # The same file operations with the files in memory, where only the protocol can look at them.
    StopServer
    StartServer 'server-memory' @('--memory')
    foreach ($mode in 'explicit', 'implicit') {
        $from = Join-Path $local "memory-$mode-from"
        $back = Join-Path $local "memory-$mode-back"
        Fresh $from
        Fresh $back
        New-Item -ItemType Directory (Join-Path $from $folder) | Out-Null
        foreach ($n in $names) { NewFile (Join-Path (Join-Path $from $folder) $n) 300000 }
        $code = Run "memory-$mode" @(
            (Open $mode), "lcd `"$from`"", "put `"$folder`"", "lcd `"$back`"", "get `"$folder`"",
            "mv `"$folder`" moved", 'rm moved', 'ls')
        Check "memory target, $mode upload, download, rename and delete" {
            $code -eq 0 -and (Tree $back) -eq (Tree $from) -and (ServerLog) -match 'audit Upload Succeeded' }
    }
}
finally {
    StopServer
    Remove-Item Env:\PEER_PASSWORD
    foreach ($directory in $local, $server) { Remove-Item -LiteralPath $directory -Recurse -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $ini, (Join-Path $Work 'winscp.rnd') -ErrorAction SilentlyContinue
}
$version = (Get-Item -LiteralPath (Join-Path (Split-Path $winscpCom) 'WinSCP.exe')).VersionInfo.ProductVersion
$reported = [regex]::Match((SessionLog 'explicit-1-up'), 'WinSCP Version [^\r\n]*').Value
Check 'nothing was left in the registry' { -not (Test-Path 'HKCU:\Software\Martin Prikryl') }
Check 'no random seed file was added to the profile' { (Test-Path -LiteralPath $seed) -eq $seedBefore }
Write-Output "peer: $reported (file version $version)"
Write-Output "$script:failures failed"
exit $script:failures
