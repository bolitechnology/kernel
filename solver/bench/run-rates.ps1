# SPDX-License-Identifier: MIT OR Apache-2.0
# Runs the single-thread ablation (one logical core, BelowNormal priority) and the thread-scaling runs. Output: JSON lines.
param([string]$Level = "segwit-80", [long]$Trials = 16777216, [int]$Reps = 3, [string]$Out = "rates.jsonl")
$hard = "target\release\boli-solver.exe"; $soft = "target-soft\release\boli-solver.exe"
function Run($exe, $mask, $argline) {
  $p = Start-Process -FilePath $exe -ArgumentList $argline -PassThru -NoNewWindow -RedirectStandardOutput "$env:TEMP\bs.out"
  $p.PriorityClass = 'BelowNormal'; try { $p.ProcessorAffinity = [IntPtr]$mask } catch {}
  $p.WaitForExit(); Get-Content "$env:TEMP\bs.out" | Add-Content $Out
}
$variants = @(
  @("A naive: portable SHA, no midstate, linear scan, all digests", $soft, "--no-midstate --no-sorted --eager"),
  @("B + SHA-NI/hardware SHA-256", $hard, "--no-midstate --no-sorted --eager"),
  @("C + midstate reuse", $hard, "--no-sorted --eager"),
  @("D + only z0,z1 per trial (early exit)", $hard, "--no-sorted"),
  @("E + sorted lookup (final)", $hard, "")
)
for ($r = 0; $r -lt $Reps; $r++) { foreach ($v in $variants) {
  Add-Content $Out ("# " + $v[0]); Run $v[1] 1 "rate --level $Level --trials $Trials --threads 1 $($v[2])" } }
foreach ($t in 1,2,4,8,16) { $mask = [int]([math]::Pow(2,$t)-1); Add-Content $Out "# threads $t (first $t logical cores)"; Run $hard $mask "rate --level $Level --trials $($Trials*$t) --threads $t" }
