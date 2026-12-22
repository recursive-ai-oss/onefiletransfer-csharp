# Drives Word and Excel against a share served by this project, through their automation interface: open by address and
# from a mapped drive, edit, save, save as, keep open past a lock refresh, and open a document someone else has locked.
#
#   powershell -ExecutionPolicy Bypass -File office.ps1 -Address http://<host>:<port>/ -BobPassword <password>
#
# Start the share first, on the same machine or on the host of a virtual machine that the guest reaches as <host>:
#
#   dotnet <driver dll> --desktop --work <directory> --open --lock-seconds 60
#
# It is plain HTTP and logs Office in by itself, so no certificate or setting is touched. <password> is bob's from the
# share's share.txt. The script makes its own documents in the share and removes them at the end. requests.log in the
# share's work directory records what Office sent.
param(
    [Parameter(Mandatory = $true)] [uri] $Address,
    [Parameter(Mandatory = $true)] [string] $BobPassword,
    [int] $HoldSeconds = 90
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
$script:failures = 0

function Check([string] $what, [scriptblock] $test) {
    $detail = ''
    try { $passed = [bool](& $test) } catch { $passed = $false; $detail = " : $($_.Exception.Message.Trim())" }
    if ($passed) { Write-Output "ok   $what" } else { Write-Output "FAIL $what$detail"; $script:failures++ }
}

# One WebDAV request as bob, the second person.
function Send([string] $method, [string] $name, [hashtable] $headers, [string] $body) {
    $request = [Net.HttpWebRequest]::Create("$Address$name")
    $request.Method = $method
    $request.Proxy = $null
    $request.Headers['Authorization'] = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("bob:$BobPassword"))
    foreach ($key in $headers.Keys) { $request.Headers[$key] = $headers[$key] }
    if ($body) {
        $bytes = [Text.Encoding]::UTF8.GetBytes($body)
        $request.ContentType = 'application/xml'
        $request.ContentLength = $bytes.Length
        $stream = $request.GetRequestStream(); $stream.Write($bytes, 0, $bytes.Length); $stream.Close()
    }
    $reply = $request.GetResponse()
    $memory = New-Object IO.MemoryStream
    $reply.GetResponseStream().CopyTo($memory)
    $result = @{ Token = $reply.Headers['Lock-Token']; Bytes = $memory.ToArray() }
    $reply.Close()
    $result
}

function Locked([string] $name) {
    [Text.Encoding]::UTF8.GetString((Send 'PROPFIND' $name @{ Depth = '0' }).Bytes) -match 'activelock'
}

# The text of the saved file's XML parts, as the server has it.
function Saved([string] $name) {
    $zip = New-Object IO.Compression.ZipArchive((New-Object IO.MemoryStream(, (Send 'GET' $name @{}).Bytes)))
    $text = ''
    foreach ($entry in $zip.Entries | Where-Object { $_.FullName -match '^(word/document|xl/sharedStrings|xl/worksheets/sheet1)\.xml$' }) {
        $reader = New-Object IO.StreamReader($entry.Open())
        $text += $reader.ReadToEnd()
        $reader.Close()
    }
    $text
}

$word = New-Object -ComObject Word.Application
$excel = New-Object -ComObject Excel.Application
$drive = $null
$held = $null
try {
    $word.DisplayAlerts = 0
    $excel.DisplayAlerts = $false
    Write-Output "Word $($word.Version) build $($word.Build), Excel $($excel.Version) build $($excel.Build)"

    # What differs between the two programs: how a file is opened and made, written to and read.
    $programs = @(
        @{
            Name = 'Word'; Extension = 'docx'
            New = { $word.Documents.Add() }
            Open = { param($path) $word.Documents.Open($path) }
            SaveAs = { param($file, $path) $file.SaveAs2($path, 16) }
            Add = { param($file, $text) $file.Content.InsertAfter("$text`r") }
            Shows = { param($file, $text) $file.Content.Text.Contains($text) }
        },
        @{
            Name = 'Excel'; Extension = 'xlsx'
            New = { $excel.Workbooks.Add() }
            Open = { param($path) $excel.Workbooks.Open($path) }
            SaveAs = { param($file, $path) $file.SaveAs($path, 51) }
            Add = { param($file, $text) $sheet = $file.Worksheets.Item(1); $row = $excel.WorksheetFunction.CountA($sheet.Columns.Item(1)) + 1; $sheet.Cells.Item($row, 1).Value2 = $text }
            Shows = { param($file, $text) $null -ne $file.Worksheets.Item(1).Columns.Item(1).Find($text) }
        })

    $drive = [char[]](90..71) | Where-Object { -not (Test-Path "${_}:\") } | Select-Object -First 1
    $drive = "${drive}:"
    & net.exe use $drive "\\$($Address.Host)@$($Address.Port)\DavWWWRoot" /persistent:no | Out-Null
    Check "map $drive" { $LASTEXITCODE -eq 0 }

    foreach ($program in $programs) {
        $p = $program.Name
        foreach ($way in 'by address', 'on a mapped drive') {
            $stem = "$($p.ToLower())-$(if ($way -eq 'by address') { 'url' } else { 'drive' })"
            $name = "$stem.$($program.Extension)"
            $copy = "$stem-copy.$($program.Extension)"
            $at = { param($n) if ($way -eq 'by address') { "$Address$n" } else { "$drive\$n" } }
            try {
                $file = & $program.New
                & $program.Add $file 'first line'
                & $program.SaveAs $file (& $at $name)
                $file.Close($false)
                Check "$p ${way}: create" { (Saved $name).Contains('first line') }

                $file = & $program.Open (& $at $name)
                Check "$p ${way}: opens for editing" { -not $file.ReadOnly }
                Write-Output "     locked while open: $(Locked $name)"
                foreach ($line in 'second line', 'third line') {
                    & $program.Add $file $line
                    $file.Save()
                    Start-Sleep -Seconds 3
                    Check "$p ${way}: save '$line'" { (& $program.Shows $file $line) -and (Saved $name).Contains($line) }
                }
                if ($way -eq 'by address') {
                    Start-Sleep -Seconds $HoldSeconds
                    & $program.Add $file 'late line'
                    $file.Save()
                    Start-Sleep -Seconds 3
                    Check "$p ${way}: save after $HoldSeconds seconds open" { (Saved $name).Contains('late line') }
                }
                & $program.SaveAs $file (& $at $copy)
                Start-Sleep -Seconds 3
                Check "$p ${way}: save as" { (Saved $copy).Contains('third line') }
                $file.Close($false)
                Start-Sleep -Seconds 5
                Check "$p ${way}: closing leaves no lock" { -not (Locked $name) -and -not (Locked $copy) }

                $held = (Send 'LOCK' $name @{ Depth = '0'; Timeout = 'Second-600' } '<?xml version="1.0" encoding="utf-8"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>bob</D:owner></D:lockinfo>').Token
                $file = & $program.Open (& $at $name)
                Check "$p ${way}: a document locked by someone else opens read-only" { $file.ReadOnly }
                $file.Close($false)
                Send 'UNLOCK' $name @{ 'Lock-Token' = $held } | Out-Null
                $held = $null
                Send 'DELETE' $name @{} | Out-Null
                Send 'DELETE' $copy @{} | Out-Null
            }
            catch {
                Check "$p ${way}" { throw $_ }
            }
        }
    }

    Write-Output 'left in the share:'
    Get-ChildItem -Force -LiteralPath "$drive\" | ForEach-Object { "     $($_.Name)" }
}
finally {
    if ($drive) { & net.exe use $drive /delete /y 2>&1 | Out-Null }
    $word.Quit($false)
    $excel.Quit()
}
Write-Output "$($script:failures) checks failed"
exit [Math]::Min($script:failures, 1)
