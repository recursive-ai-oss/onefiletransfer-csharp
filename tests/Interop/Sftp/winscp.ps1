# Drives WinSCP, as a black box, through its scripting interface (winscp.com) against SftpServer.Listen on loopback
# (tests/Interop/SftpHost/Listen.cs), and checks each result in the server's own directory: host keys, password and key
# logins, listing, transfers, names, times, renaming and deleting, large and many files, resuming after a dropped network,
# and each SFTP version WinSCP can be set to. Its settings and logs stay in the work directory; the registry is not used.
#
#   powershell -ExecutionPolicy Bypass -File tests\Interop\Sftp\winscp.ps1 -Driver <SftpHost.dll> -WinScp <dir> -Work <dir>
#
# <SftpHost.dll> is tests/Interop/SftpHost built with IncludeSftp=true; <dir> is what tools\fetch-winscp.cmd printed.
# Needs dotnet and the OpenSSH client's ssh-keygen.
param(
    [Parameter(Mandatory = $true)] [string] $Driver,
    [Parameter(Mandatory = $true)] [string] $WinScp,
    [Parameter(Mandatory = $true)] [string] $Work,
    [int] $LargeMegabytes = 500,
    [int] $ResumeMegabytes = 120,
    [int] $SmallFiles = 1000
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
$keys = Join-Path $Work 'keys'
foreach ($directory in $server, $local, $logs, $keys) { Fresh $directory }
$data = Join-Path $server 'files\lena'
New-Item -ItemType Directory -Force $data, (Join-Path $server 'keys') | Out-Null
$ini = Join-Path $Work 'winscp.ini'
if (Test-Path -LiteralPath $ini) { Remove-Item -LiteralPath $ini }

$password = [guid]::NewGuid().ToString('N')
$env:SFTPHOST_PASSWORD = $password
$script:process = $null
$script:port = 0
$script:relay = 0
$script:fingerprint = ''
$script:starts = 0

function StartServer([string] $hostKey) {
    $script:starts++
    $ready = Join-Path $server 'server.env'
    if (Test-Path -LiteralPath $ready) { Remove-Item -LiteralPath $ready }
    $script:process = Start-Process dotnet -PassThru -WindowStyle Hidden `
        -ArgumentList "`"$Driver`" --listen --work `"$server`" --key `"$(Join-Path $keys $hostKey)`" --port $($script:port)" `
        -RedirectStandardOutput (Join-Path $logs "server-$($script:starts).out") `
        -RedirectStandardError (Join-Path $logs "server-$($script:starts).err")
    for ($i = 0; $i -lt 150 -and -not (Test-Path -LiteralPath $ready); $i++) { Start-Sleep -Milliseconds 200 }
    $values = Get-Content -LiteralPath $ready | ConvertFrom-StringData
    $script:port = [int]$values.PORT
    $script:relay = [int]$values.RELAY_PORT
    $script:fingerprint = $values.FINGERPRINT
}

function StopServer {
    if ($script:process -and -not $script:process.HasExited) { Stop-Process -Id $script:process.Id; $script:process.WaitForExit() }
}

function ServerLog { (Get-ChildItem -LiteralPath $logs -Filter 'server-*.out' | Sort-Object Name | ForEach-Object { Get-Content -LiteralPath $_.FullName -Encoding UTF8 }) -join "`n" }

# WinSCP writes a fingerprint as algorithm, bits and the SHA-256 digest; the server's key is ECDSA P-256.
function Pin([string] $fingerprint) { 'ecdsa-sha2-nistp256 256 ' + $fingerprint.Substring('SHA256:'.Length) }

# The open command. By default the server's fingerprint is given, so that no stored host key is needed; an empty
# $hostKey leaves it to what WinSCP has stored.
function Open([string] $options, [int] $at = 0, [string] $secret = $password, [string] $hostKey = 'given') {
    if ($at -eq 0) { $at = $script:port }
    $credentials = if ($secret) { "lena:$secret" } else { 'lena' }
    $check = if ($hostKey -eq 'given') { "-hostkey=`"$(Pin $script:fingerprint)`"" } elseif ($hostKey) { "-hostkey=`"$hostKey`"" } else { '' }
    "open sftp://$credentials@127.0.0.1:$at/ -timeout=60 $check $options"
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

# Upload, list, download, overwrite, times, rename and delete, with the session options given.
function Battery([string] $label, [string] $options, [string[]] $winscpOptions = @()) {
    Fresh $data
    $from = Join-Path $local "$label-from"
    $back = Join-Path $local "$label-back"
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
    $code = Run "$label-1-up" @((Open $options), "lcd `"$from`"", "put `"$folder`"", "ls `"$folder`"", "stat `"$folder/plain.txt`"") $winscpOptions
    Check "$label upload of a folder, listing and stat" { $code -eq 0 }
    Check "$label stored names and content match" { (Tree $data) -eq (Tree $from) }
    Check "$label stored files keep their modification time" {
        @(Get-ChildItem -LiteralPath (Join-Path $data $folder) | Where-Object { $_.LastWriteTimeUtc -ne $when }).Count -eq 0 }

    $code = Run "$label-2-down" @((Open $options), "lcd `"$back`"", "get `"$folder`"") $winscpOptions
    Check "$label download of the folder matches, times included" {
        $code -eq 0 -and (Tree $back) -eq (Tree $from) -and
        @(Get-ChildItem -LiteralPath (Join-Path $back $folder) | Where-Object { [Math]::Abs(($_.LastWriteTimeUtc - $when).TotalSeconds) -ge 1 }).Count -eq 0 }

    foreach ($n in $names) { NewFile (Join-Path (Join-Path $from $folder) $n) 220000 }
    $code = Run "$label-3-over" @((Open $options), "lcd `"$from`"", "put `"$folder`"") $winscpOptions
    Check "$label overwriting every file" { $code -eq 0 -and (Tree $data) -eq (Tree $from) }

    $code = Run "$label-4-manage" @(
        (Open $options),
        'mkdir made',
        "mkdir `"made/inner $cyrillic`"",
        "mv `"$folder/two words.txt`" `"made/renamed $e.txt`"",
        "mv `"$folder`" moved",
        'rm moved/plain.txt') $winscpOptions
    Check "$label create, move a file and a folder, delete a file" {
        $code -eq 0 -and (Test-Path -LiteralPath (Join-Path $data "made\inner $cyrillic")) -and
        (Test-Path -LiteralPath (Join-Path $data "made\renamed $e.txt")) -and -not (Test-Path -LiteralPath (Join-Path $data $folder)) -and
        -not (Test-Path -LiteralPath (Join-Path $data 'moved\plain.txt')) -and @(Get-ChildItem -LiteralPath (Join-Path $data 'moved')).Count -eq 3 }

    $code = Run "$label-5-delete" @((Open $options), "rmdir `"made/inner $cyrillic`"", 'rm made', 'rm moved', 'ls') $winscpOptions
    Check "$label delete an empty folder and two with files" { $code -eq 0 -and (Tree $data) -eq '' }
}

try {
    StartServer 'host_key'
    $firstFingerprint = $script:fingerprint

    # Host keys and logins.
    $code = Run 'trust-1-unknown' @((Open '' -hostKey ''), 'ls')
    Check 'first contact: an unknown host key stops a script' { $code -ne 0 -and $script:output -match 'host key' }
    $code = Run 'trust-2-accept' @((Open '' -hostKey 'acceptnew'), 'ls')
    Check 'first contact: the key is accepted when asked' { $code -eq 0 }
    $code = Run 'trust-3-stored' @((Open '' -hostKey ''), 'ls')
    Check 'second contact: the stored host key is enough' { $code -eq 0 }
    $code = Run 'trust-4-pinned' @((Open '' -at $script:relay), 'ls')
    Check 'a pinned fingerprint is enough where nothing is stored' { $code -eq 0 }

    $code = Run 'login-wrong' @((Open '' -secret 'not-the-password'), 'ls')
    Check 'a wrong password is refused' { $code -ne 0 }
    foreach ($type in 'ed25519', 'rsa') {
        $key = Join-Path $keys $type
        cmd /c "ssh-keygen -q -t $type -N `"`" -f `"$key`""
        & $winscpCom /keygen $key "/output=$key.ppk" "/ini=$ini" | Out-Null
        Copy-Item -LiteralPath "$key.pub" (Join-Path $server 'keys\lena') -Force
        $code = Run "login-$type" @((Open "-privatekey=`"$key.ppk`"" -secret ''), 'ls')
        Check "login with an $type key" { $code -eq 0 }
    }

    Battery 'default' ''

    # The version each setting of SFTPMaxVersion ends up with.
    foreach ($setting in 'default', '3', '4', '5', '6') {
        $raw = if ($setting -eq 'default') { '' } else { "-rawsettings SFTPMaxVersion=$setting" }
        $code = Run "version-$setting" @((Open $raw), 'ls') @('/loglevel=1')
        $negotiated = [regex]::Match((SessionLog "version-$setting"), 'SFTP (protocol )?version (\d) negotiated').Groups[2].Value
        Write-Output "note SFTPMaxVersion $setting negotiates version $negotiated (exit $code)"
        if ($setting -ne 'default' -and $code -eq 0) { Battery "v$setting" $raw }
    }

    # A large file both ways, and many small ones at once.
    Fresh $data
    $large = Join-Path $local 'large.bin'
    NewFile $large ($LargeMegabytes * 1MB)
    $sent = Hash $large
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $code = Run 'large-up' @((Open ''), "put `"$large`"")
    Check "large: $LargeMegabytes MiB up ($([int]$clock.Elapsed.TotalSeconds) s)" { $code -eq 0 -and (Hash (Join-Path $data 'large.bin')) -eq $sent }
    Remove-Item -LiteralPath $large
    $clock.Restart()
    $code = Run 'large-down' @((Open ''), "get large.bin `"$large`"")
    Check "large: $LargeMegabytes MiB down ($([int]$clock.Elapsed.TotalSeconds) s)" { $code -eq 0 -and (Hash $large) -eq $sent }
    Remove-Item -LiteralPath $large, (Join-Path $data 'large.bin')

    $many = Join-Path $local 'many'
    $manyBack = Join-Path $local 'many-back'
    Fresh $many
    Fresh $manyBack
    for ($i = 0; $i -lt $SmallFiles; $i++) {
        $directory = Join-Path $many "d$($i % 10)"
        if ($i -lt 10) { New-Item -ItemType Directory $directory | Out-Null }
        NewFile (Join-Path $directory "f$i.bin") ($random.Next(0, 4096))
    }
    $code = Run 'many-up' @((Open ''), "put `"$many`"")
    Check "many: $SmallFiles files up" { $code -eq 0 -and (Tree (Join-Path $data 'many')) -eq (Tree $many) }
    $code = Run 'many-down' @((Open ''), "lcd `"$manyBack`"", 'get many')
    Check "many: $SmallFiles files down" { $code -eq 0 -and (Tree (Join-Path $manyBack 'many')) -eq (Tree $many) }

    # Resume after the network drops, first with WinSCP told to give up rather than reconnect, then left to reconnect by itself.
    Fresh $data
    $big = Join-Path $local 'big.bin'
    $stored = Join-Path $data 'big.bin'
    $cut = Join-Path $server 'cut'
    $half = [long]($ResumeMegabytes * 1MB / 2)
    NewFile $big ($ResumeMegabytes * 1MB)
    $first = Hash $big
    # One more setting for the list after /rawconfig: no reconnecting by itself.
    $giveUp = 'Interface\SessionReopenAuto=0'
    # WinSCP keeps a raw setting in its INI file, so the later runs set it back.
    $once = @((Open '' -at $script:relay))

    [IO.File]::WriteAllText($cut, "up $half")
    $code = Run 'resume-1-cut' ($once + "put `"$big`"") $giveUp
    Check 'resume: a cut upload fails and nothing is visible' { $code -ne 0 -and -not (Test-Path -LiteralPath $cut) -and (Tree $data) -notmatch '(?m)^big\.bin ' }
    $code = Run 'resume-2-again' ($once + "put -resume `"$big`"") $giveUp
    Check 'resume: the upload of a new file is carried on, content matches' { $code -eq 0 -and (SessionLog 'resume-2-again') -match 'Resuming file transfer' -and (Hash $stored) -eq $first }

    NewFile $big ($ResumeMegabytes * 1MB)
    $second = Hash $big
    [IO.File]::WriteAllText($cut, "up $half")
    $code = Run 'resume-3-cut-over' ($once + "put `"$big`"") $giveUp
    Check 'resume: a cut upload over a file leaves the old file' { $code -ne 0 -and (Hash $stored) -eq $first }
    $code = Run 'resume-4-again' ($once + "put -resume `"$big`"") $giveUp
    Check 'resume: the replacement is carried on, content is the new file' { $code -eq 0 -and (SessionLog 'resume-4-again') -match 'Resuming file transfer' -and (Hash $stored) -eq $second }

    $down = Join-Path $local 'down'
    Fresh $down
    [IO.File]::WriteAllText($cut, "down $half")
    $code = Run 'resume-5-cut-down' ($once + "get big.bin `"$down\`"") $giveUp
    Check 'resume: a cut download fails' { $code -ne 0 -and -not (Test-Path -LiteralPath (Join-Path $down 'big.bin')) }
    $code = Run 'resume-6-again' ($once + "get -resume big.bin `"$down\`"") $giveUp
    Check 'resume: the download is carried on, content matches' { $code -eq 0 -and (SessionLog 'resume-6-again') -match 'Resuming file transfer' -and (Hash (Join-Path $down 'big.bin')) -eq $second }

    NewFile $big ($ResumeMegabytes * 1MB)
    $third = Hash $big
    [IO.File]::WriteAllText($cut, "up $half")
    $code = Run 'resume-7-auto-up' @((Open '' -at $script:relay), "put `"$big`"") 'Interface\SessionReopenAuto=5000'
    Check 'resume: WinSCP reconnects by itself and finishes the upload' { $code -eq 0 -and -not (Test-Path -LiteralPath $cut) -and (Hash $stored) -eq $third }
    Fresh $down
    [IO.File]::WriteAllText($cut, "down $half")
    $code = Run 'resume-8-auto-down' @((Open '' -at $script:relay), "get big.bin `"$down\`"") 'Interface\SessionReopenAuto=5000'
    Check 'resume: WinSCP reconnects by itself and finishes the download' { $code -eq 0 -and -not (Test-Path -LiteralPath $cut) -and (Hash (Join-Path $down 'big.bin')) -eq $third }

    # Without the temporary name: the file is written under its own.
    NewFile $big ($ResumeMegabytes * 1MB)
    $fourth = Hash $big
    [IO.File]::WriteAllText($cut, "up $half")
    $code = Run 'resume-9-direct-cut' ($once + "put -resumesupport=off `"$big`"") $giveUp
    Check 'no temporary name: a cut upload over a file leaves the old file' { $code -ne 0 -and (Hash $stored) -eq $third }
    $code = Run 'resume-10-direct-again' ($once + "put -resume -resumesupport=off `"$big`"") $giveUp
    Check 'no temporary name: sending again stores the new file' { $code -eq 0 -and (Hash $stored) -eq $fourth }
    [IO.File]::WriteAllText($cut, "up $half")
    $code = Run 'resume-11-direct-auto' @((Open '' -at $script:relay), 'option batch abort', "put -resumesupport=off `"$big`" direct.bin") 'Interface\SessionReopenAuto=5000'
    Check 'no temporary name: WinSCP reconnects by itself and the new file is whole' { $code -eq 0 -and (Hash (Join-Path $data 'direct.bin')) -eq $fourth }

    $start = Join-Path $local 'append.bin'
    NewFile $start 100000
    $code = Run 'append-1' @((Open ''), "put `"$start`"", "put -append `"$start`"")
    Check 'append doubles the file' { $code -eq 0 -and (Get-Item -LiteralPath (Join-Path $data 'append.bin')).Length -eq 200000 }

    # What the application was told.
    Fresh $data
    $seen = (ServerLog).Length
    $report = Join-Path $local 'report.csv'
    NewFile $report 300000
    $code = Run 'event-1' @((Open ''), "put `"$report`"") @('/loglevel=1')
    Start-Sleep -Seconds 1
    $events = (ServerLog).Substring($seen).Trim()
    Write-Output "note onUpload for a 300 kB file, WinSCP's defaults: $events"
    Check 'event: with WinSCP''s temporary name onUpload names the file, once' { $code -eq 0 -and $events -match '^upload user=lena path=/report\.csv bytes=300000 sha256=\w+$' }
    $code = Run 'event-3-replace' @((Open ''), "put `"$report`"") @('/loglevel=1')
    Check 'event: the file is replaced through the temporary name' { $code -eq 0 -and (Hash (Join-Path $data 'report.csv')) -eq (Hash $report) }
    Fresh $data
    $seen = (ServerLog).Length
    $code = Run 'event-2' @((Open ''), "put -resumesupport=off `"$report`"")
    Start-Sleep -Seconds 1
    $events = (ServerLog).Substring($seen).Trim()
    Check 'event: with -resumesupport=off onUpload names the file, once' { $code -eq 0 -and $events -match '^upload user=lena path=/report\.csv bytes=300000 sha256=\w+$' }

    # The server comes back with another key.
    StopServer
    StartServer 'other_key'
    Check 'the server now has another host key' { $script:fingerprint -ne $firstFingerprint }
    $code = Run 'changed-1-stored' @((Open '' -hostKey ''), 'ls')
    Check 'a changed host key is refused against the stored one' { $code -ne 0 }
    $code = Run 'changed-2-acceptnew' @((Open '' -hostKey 'acceptnew'), 'ls')
    Check 'a changed host key is refused even when new keys are accepted' { $code -ne 0 }
    $code = Run 'changed-3-pinned' @((Open '' -hostKey (Pin $firstFingerprint)), 'ls')
    Check 'a changed host key is refused against the old fingerprint' { $code -ne 0 }
}
finally {
    StopServer
    Remove-Item Env:\SFTPHOST_PASSWORD
    foreach ($directory in $local, $server, $keys) { Remove-Item -LiteralPath $directory -Recurse -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $ini, (Join-Path $Work 'winscp.rnd') -ErrorAction SilentlyContinue
}
Check 'nothing was left in the registry' { -not (Test-Path 'HKCU:\Software\Martin Prikryl') }
Check 'no random seed file was added to the profile' { (Test-Path -LiteralPath $seed) -eq $seedBefore }
Write-Output "$script:failures failed"
exit $script:failures
