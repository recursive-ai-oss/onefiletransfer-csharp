# Drives the Windows WebDAV client (the WebClient service) against a share served by this project on loopback, with
# ordinary file operations on the UNC path or a mapped drive, and checks each result in the server's own directory.
#
#   powershell -ExecutionPolicy Bypass -File tests\Interop\WebDav\windows.ps1 -Driver <driver dll> -Work <directory>
#
# <driver dll> is the built tests/Interop/WebDav assembly. The script changes no setting and trusts no certificate. Using
# the share starts the WebClient service, which the caller has to allow for and stop again. requests.log in the work
# directory records what the client sent.
#
# By default the share is served over plain HTTP and logs the client in itself (see DesktopShare.cs). With -Https it is
# served over TLS and the client signs in with Basic authentication, first as a user with an ASCII password and then as one
# whose password is not ASCII. The share prints the thumbprint of its certificate, which is for localhost only, is not an
# authority and lasts a day, and the script waits until that certificate is among the machine's trusted roots: an
# administrator adds <work>\share's test-certificate.cer there before, and removes it after. The key stays in the share's
# memory, apart from the copy Windows keeps in the user's key storage while the share runs, which the script checks is gone
# afterwards. With -Hold the share and the mapped drive stay, to try Explorer by hand, until a file <work>\finish appears.
param(
    [Parameter(Mandatory = $true)] [string] $Driver,
    [Parameter(Mandatory = $true)] [string] $Work,
    [int] $LargeMegabytes = 60,
    [switch] $Https,
    [int] $TrustMinutes = 30,
    [switch] $Hold,
    [int] $HoldMinutes = 30
)
$ErrorActionPreference = 'Stop'
$script:failures = 0

function Check([string] $what, [scriptblock] $test) {
    $detail = ''
    try { $passed = [bool](& $test) } catch { $passed = $false; $detail = " : $($_.Exception.Message.Trim())" }
    if ($passed) { Write-Output "ok   $what" } else { Write-Output "FAIL $what$detail"; $script:failures++ }
}

function Hash([string] $path) { (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash }

function NewFile([string] $path, [int] $length) {
    $bytes = New-Object byte[] $length
    (New-Object Random).NextBytes($bytes)
    [IO.File]::WriteAllBytes($path, $bytes)
}

New-Item -ItemType Directory -Force $Work | Out-Null
$Work = (Resolve-Path -LiteralPath $Work).Path
$local = Join-Path $Work 'local'
# Storage.Local gives each user a directory of its own name.
$data = Join-Path $Work 'data\alice'
New-Item -ItemType Directory -Force $local, $data | Out-Null

$mode = if ($Https) { "--minutes $($TrustMinutes + $HoldMinutes + 15) --listeners 3" } else { '--open' }
Remove-Item -LiteralPath (Join-Path $Work 'stop'), (Join-Path $Work 'finish'), (Join-Path $Work 'share.txt') -ErrorAction SilentlyContinue
$keys = @("$env:APPDATA\Microsoft\Crypto\Keys", "$env:APPDATA\Microsoft\Crypto\RSA")
function KeyFiles { @(Get-ChildItem -LiteralPath $keys -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object FullName) }
$keysBefore = KeyFiles
$server = Start-Process dotnet -ArgumentList "`"$Driver`" --desktop --work `"$Work`" $mode" -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput (Join-Path $Work 'server.out') -RedirectStandardError (Join-Path $Work 'server.err')
$drive = $null
try {
    $ready = Join-Path $Work 'share.txt'
    for ($i = 0; $i -lt 100 -and -not (Test-Path $ready); $i++) { Start-Sleep -Milliseconds 200 }
    Start-Sleep -Milliseconds 500
    $share = Get-Content -LiteralPath $ready -Encoding UTF8
    function Value([string] $name) { ($share -match "^$name ") -replace "^$name ", '' }
    $port = Value 'port'
    $unc = "\\localhost@$port\DavWWWRoot"
    $credentials = @()
    if ($Https) {
        $unc = "\\localhost@SSL@$port\DavWWWRoot"
        $credentials = @((Value 'password'), '/user:alice')
        $thumbprint = Value 'thumbprint'
        Write-Output "certificate $(Join-Path $Work 'test-certificate.cer')"
        Write-Output "SHA-1 thumbprint $thumbprint"
        Write-Output "waiting up to $TrustMinutes minutes for it to be trusted"
        $until = (Get-Date).AddMinutes($TrustMinutes)
        while (-not (Test-Path "Cert:\LocalMachine\Root\$thumbprint")) {
            if ((Get-Date) -gt $until) { throw 'the certificate was not added' }
            Start-Sleep -Seconds 5
        }
        Write-Output 'the certificate is trusted'
    }

    # A free letter, mapped for this run only.
    $drive = [char[]](90..71) | Where-Object { -not (Test-Path "${_}:\") } | Select-Object -First 1
    $drive = "${drive}:"
    $mapped = & net.exe use $drive $unc @credentials /persistent:no 2>&1
    Check "map $drive to $unc" { $LASTEXITCODE -eq 0 }
    Write-Output "     $mapped"

    # Spaces, letters outside ASCII (spelled by code so that this file stays ASCII), '#', '%' and '+'.
    $names = @(
        'plain.txt',
        'with space.txt',
        "$([char]0xDC)mlaut $([char]0xE9)$([char]0x4E2D).txt",
        'hash#1.txt',
        '100% sure.txt',
        'a+b.txt',
        'all # % + and space.txt'
    )
    foreach ($name in $names) {
        $source = Join-Path $local $name
        NewFile $source 20000
        Check "upload '$name'" { Copy-Item -LiteralPath $source -Destination "$drive\$name"; (Hash (Join-Path $data $name)) -eq (Hash $source) }
    }

    Check 'list shows every name' {
        $listed = (Get-ChildItem -LiteralPath "$drive\").Name
        @($names | Where-Object { $listed -cnotcontains $_ }).Count -eq 0
    }

    foreach ($name in $names) {
        $source = Join-Path $local $name
        Check "open '$name'" { (Hash "$drive\$name") -eq (Hash $source) }
        NewFile $source 30000
        Check "overwrite '$name'" { Copy-Item -LiteralPath $source -Destination "$drive\$name" -Force; (Hash (Join-Path $data $name)) -eq (Hash $source) }
    }

    $folder = "dir # % + $([char]0xE9)"
    Check "create directory '$folder'" { New-Item -ItemType Directory -Path "$drive\$folder" | Out-Null; Test-Path -LiteralPath (Join-Path $data $folder) -PathType Container }
    foreach ($name in $names) {
        $source = Join-Path $local $name
        $renamed = "renamed $name"
        Check "rename '$name'" {
            Rename-Item -LiteralPath "$drive\$name" -NewName $renamed
            (Test-Path -LiteralPath (Join-Path $data $renamed)) -and -not (Test-Path -LiteralPath (Join-Path $data $name))
        }
        Check "move '$renamed' into the directory" {
            Move-Item -LiteralPath "$drive\$renamed" -Destination "$drive\$folder\$name"
            (Hash (Join-Path $data "$folder\$name")) -eq (Hash $source) -and -not (Test-Path -LiteralPath (Join-Path $data $renamed))
        }
        Check "copy '$name' out of the directory" { Copy-Item -LiteralPath "$drive\$folder\$name" -Destination "$drive\$name"; (Hash (Join-Path $data $name)) -eq (Hash $source) }
        Check "delete '$name'" { Remove-Item -LiteralPath "$drive\$name"; -not (Test-Path -LiteralPath (Join-Path $data $name)) }
    }

    $moved = "moved $folder"
    Check 'rename the directory with its files' {
        Rename-Item -LiteralPath "$drive\$folder" -NewName $moved
        @(Get-ChildItem -LiteralPath (Join-Path $data $moved)).Count -eq $names.Count -and -not (Test-Path -LiteralPath (Join-Path $data $folder))
    }
    # One file at a time and then the empty directory: nothing is ever deleted recursively through the mapped drive.
    Check 'delete the files and then the empty directory' {
        foreach ($name in $names) { [IO.File]::Delete("$drive\$moved\$name") }
        [IO.Directory]::Delete("$drive\$moved")
        -not (Test-Path -LiteralPath (Join-Path $data $moved))
    }

    Check 'save in place' {
        [IO.File]::WriteAllText("$drive\saved.txt", 'first')
        [IO.File]::WriteAllText("$drive\saved.txt", 'first and second')
        [IO.File]::ReadAllText((Join-Path $data 'saved.txt')) -ceq 'first and second' -and [IO.File]::ReadAllText("$drive\saved.txt") -ceq 'first and second'
    }

    if ($Https) {
        Check 'the client signed in as alice' { (Get-Content (Join-Path $Work 'requests.log')) -match 'Basic \(user alice,' }
    }

    # The same without a drive letter.
    Check 'UNC: save and open' { [IO.File]::WriteAllText("$unc\unc.txt", 'first'); [IO.File]::ReadAllText("$unc\unc.txt") -ceq 'first' -and [IO.File]::ReadAllText((Join-Path $data 'unc.txt')) -ceq 'first' }
    Check 'UNC: change a file in place' {
        $stream = [IO.File]::Open("$unc\unc.txt", 'Open', 'ReadWrite')
        try { $stream.Position = 0; $stream.WriteByte([byte][char]'F'); $stream.Position = $stream.Length; $stream.WriteByte([byte][char]'!') } finally { $stream.Close() }
        [IO.File]::ReadAllText((Join-Path $data 'unc.txt')) -ceq 'First!'
    }
    Check 'UNC: copy' { Copy-Item -LiteralPath "$unc\unc.txt" -Destination "$unc\unc copy.txt"; [IO.File]::ReadAllText((Join-Path $data 'unc copy.txt')) -ceq 'First!' }
    Check 'UNC: rename' { Rename-Item -LiteralPath "$unc\unc copy.txt" -NewName 'unc renamed.txt'; (Test-Path -LiteralPath (Join-Path $data 'unc renamed.txt')) -and -not (Test-Path -LiteralPath (Join-Path $data 'unc copy.txt')) }
    Check 'UNC: delete' {
        [IO.File]::Delete("$unc\unc renamed.txt"); [IO.File]::Delete("$unc\unc.txt")
        -not (Test-Path -LiteralPath (Join-Path $data 'unc renamed.txt')) -and -not (Test-Path -LiteralPath (Join-Path $data 'unc.txt'))
    }

    # Under the client's default limit, so that a large file is also read back.
    $medium = Join-Path $local 'medium.bin'
    NewFile $medium 45000000
    Check 'upload a file of 45 MB' { Copy-Item -LiteralPath $medium -Destination "$drive\medium.bin"; (Hash (Join-Path $data 'medium.bin')) -eq (Hash $medium) }
    Copy-Item -LiteralPath $medium -Destination (Join-Path $data 'medium served.bin') -Force
    Check 'download a file of 45 MB' { Copy-Item -LiteralPath "$drive\medium served.bin" -Destination (Join-Path $local 'medium back.bin'); (Hash (Join-Path $local 'medium back.bin')) -eq (Hash $medium) }

    # Beyond the client's default FileSizeLimitInBytes of 50,000,000.
    $large = Join-Path $local 'large.bin'
    NewFile $large ($LargeMegabytes * 1000000)
    Check "upload a file of $LargeMegabytes MB" { Copy-Item -LiteralPath $large -Destination "$drive\large.bin"; (Hash (Join-Path $data 'large.bin')) -eq (Hash $large) }
    Copy-Item -LiteralPath $large -Destination (Join-Path $data 'served.bin') -Force
    # The client refuses to download more than FileSizeLimitInBytes, going by the size in the listing.
    $limit = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\WebClient\Parameters').FileSizeLimitInBytes
    $back = Join-Path $local 'back.bin'
    if ($LargeMegabytes * 1000000 -le $limit) {
        Check "download a file of $LargeMegabytes MB" { Copy-Item -LiteralPath "$drive\served.bin" -Destination $back; (Hash $back) -eq (Hash $large) }
    } else {
        Check "the client refuses to download $LargeMegabytes MB, over its limit of $limit bytes" {
            try { Copy-Item -LiteralPath "$drive\served.bin" -Destination $back; $false }
            catch { Write-Host "     $($_.Exception.Message.Trim())"; -not (Test-Path -LiteralPath $back) }
        }
    }

    if ($Https) {
        # Each user gets a port of its own: the client remembers a sign-in by server. These come last, because a refused
        # login makes the server slow the address down.
        $ports = (Value 'ports') -split ' '
        $next = 1
        foreach ($user in 'dave', 'carol') {
            $other = "\\localhost@SSL@$($ports[$next++])\DavWWWRoot"
            $output = & { $ErrorActionPreference = 'Continue'; & net.exe use $other (Value $user) "/user:$user" /persistent:no 2>&1 }
            $code = $LASTEXITCODE
            Check "sign in as $user, whose password is not ASCII" { $code -eq 0 -and (Test-Path -LiteralPath "$other\saved.txt") }
            $said = $output | ForEach-Object { "$_" } | Where-Object { $_ -and $_ -ne 'System.Management.Automation.RemoteException' }
            Write-Output "     net use exit ${code}: $($said -join ' ')"
            $sent = Get-Content (Join-Path $Work 'requests.log') | Select-String -Pattern "Basic \(user $user, [^)]*\)" -AllMatches | ForEach-Object { $_.Matches.Value } | Sort-Object -Unique
            Write-Output "     sent as: $($sent -join '; ')"
            if ($code -eq 0) { & net.exe use $other /delete /y 2>&1 | Out-Null }
        }
        Check 'no password was saved' { -not ((& cmdkey.exe /list) -match 'localhost') }
    }

    if ($Hold) {
        Write-Output "holding: drive $drive"
        [IO.File]::WriteAllText((Join-Path $Work 'held.txt'), $drive)
        $until = (Get-Date).AddMinutes($HoldMinutes)
        while (-not (Test-Path (Join-Path $Work 'finish')) -and (Get-Date) -lt $until) { Start-Sleep -Seconds 2 }
    }
}
finally {
    if ($drive) {
        & net.exe use $drive /delete /y 2>&1 | Out-Null
        Check "the drive $drive is removed" { -not (Test-Path "$drive\") }
    }
    [IO.File]::WriteAllText((Join-Path $Work 'stop'), '')
    Check 'the share stops' { $server.WaitForExit(30000) }
    if (-not $server.HasExited) { Stop-Process -Id $server.Id }
    Remove-Item -LiteralPath (Join-Path $Work 'share.txt') -ErrorAction SilentlyContinue
    if ($Https) {
        Check 'no key of the share is left in the key storage' { @(KeyFiles | Where-Object { $keysBefore -notcontains $_ }).Count -eq 0 }
    }
}
Write-Output "$($script:failures) checks failed"
exit [Math]::Min($script:failures, 1)
