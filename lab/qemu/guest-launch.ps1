$ErrorActionPreference = 'Stop'
$cfg = Get-Content -Raw -LiteralPath 'C:\lab\work\play.json' | ConvertFrom-Json
New-Item -ItemType Directory -Force -Path 'C:\lab\run' | Out-Null
$p = Start-Process -FilePath ([string]$cfg.javaw) -ArgumentList ([string]$cfg.args) -WorkingDirectory ([string]$cfg.gameDir) -PassThru
Write-Output ("pid=" + $p.Id)
