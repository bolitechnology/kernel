# SPDX-License-Identifier: MIT OR Apache-2.0
# Solve-time distributions on fresh keys per run. BelowNormal priority; pinned to the first N logical cores.
param([string]$Out = "distribution.jsonl")
function Run($mask, $argline, $tag) {
  Add-Content $Out "# $tag"
  $p = Start-Process -FilePath "target\release\boli-solver.exe" -ArgumentList $argline -PassThru -NoNewWindow -RedirectStandardOutput "$env:TEMP\bd.out"
  $p.PriorityClass = 'BelowNormal'; try { $p.ProcessorAffinity = [IntPtr]$mask } catch {}
  $p.WaitForExit(); Get-Content "$env:TEMP\bd.out" | Add-Content $Out
}
Run 1 "distribution --level debug-64 --runs 100 --threads 1 --seed 1" "debug-64, 100 runs, 1 thread"
Run 1 "distribution --level debug-72 --runs 30 --threads 1 --seed 2" "debug-72, 30 runs, 1 thread"
Run 255 "distribution --level segwit-80 --runs 5 --threads 8 --seed 3" "segwit-80, 5 runs, 8 threads (first 8 logical cores)"
