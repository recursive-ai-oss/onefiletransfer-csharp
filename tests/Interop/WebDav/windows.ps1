# Drives the Windows WebDAV client (the WebClient service) against a share served by this project on loopback, with
# ordinary file operations on the UNC path or a mapped drive, and checks each result in the server's own directory.
#
#   powershell -ExecutionPolicy Bypass -File tests\Interop\WebDav\windows.ps1 -Driver <driver dll> -Work <directory>
#
# <driver dll> is the built tests/Interop/WebDav assembly. It changes nothing by itself: the share is served over plain
# HTTP and logs the client in itself (see DesktopShare.cs), so no certificate is trusted and no password is given. Using
# the share starts the WebClient service, which the caller has to allow for and stop again. requests.log in the work
# directory records what the client sent.
param(
    [Parameter(Mandatory = $true)] [string] $Driver,
    [Parameter(Mandatory = $true)] [string] $Work,
    [int] $LargeMegabytes = 60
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

$server = Start-Process dotnet -ArgumentList "`"$Driver`" --desktop --work `"$Work`" --open" -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput (Join-Path $Work 'server.out') -RedirectStandardError (Join-Path $Work 'server.err')
$drive = $null
try {
    $ready = Join-Path $Work 'share.txt'
    for ($i = 0; $i -lt 100 -and -not (Test-Path $ready); $i++) { Start-Sleep -Milliseconds 200 }
    $port = ((Get-Content $ready) -match '^port ') -replace '^port ', ''
    $unc = "\\localhost@$port\DavWWWRoot"

    # A free letter, mapped for this run only.
    $drive = [char[]](90..71) | Where-Object { -not (Test-Path "${_}:\") } | Select-Object -First 1
    $drive = "${drive}:"
    $mapped = & net.exe use $drive $unc /persistent:no 2>&1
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
}
finally {
    if ($drive) {
        & net.exe use $drive /delete /y 2>&1 | Out-Null
        Check "the drive $drive is removed" { -not (Test-Path "$drive\") }
    }
    if (-not $server.HasExited) { Stop-Process -Id $server.Id }
}
Write-Output "$($script:failures) checks failed"
exit [Math]::Min($script:failures, 1)
