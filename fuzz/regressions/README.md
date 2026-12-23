# Fuzzing

`fuzz/fetch-tools.sh <tools>` fetches the pinned tools (Linux x64). `fuzz/run.sh <target|all> <seconds> <work> <tools>`
builds, instruments and fuzzes; the same work directory carries a campaign on. The targets are in
`fuzz/OneFileTransfer.Fuzz/Targets`.

An input that made a target fail goes in a folder named after the target, here: `regressions/<target>/<any name>`. The
test project replays every one of them, and every target's seeds, through the targets themselves, so saving the file is
all it takes to turn a finding into a test.

```
dotnet run --project fuzz/OneFileTransfer.Fuzz -- replay <target> <file>
```
