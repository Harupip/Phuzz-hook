[CmdletBinding()]
param(
    [ValidateSet("online-linked")]
    [string]$Mode = "online-linked",
    [ValidatePattern('^[a-zA-Z0-9_.-]+$')]
    [string]$PluginSlug,
    [ValidatePattern('^[a-zA-Z0-9_.() -]*$')]
    [string]$Theme,
    [ValidatePattern('^[a-zA-Z0-9_., -]*$')]
    [string[]]$DependsOn,
    [switch]$AllPlugins,
    [switch]$ForcePlugins,
    [switch]$NoFollowLogs,
    [ValidateRange(1, 86400)]
    [int]$WebTimeoutSeconds = 240,
    [ValidateRange(1, 86400)]
    [int]$SeedWaitSeconds = 45,
    [switch]$UseZendDiscovery,
    [ValidateRange(1, 120)]
    [int]$OnlineTimeoutSeconds,
    [ValidateRange(1, 20)]
    [int]$OnlineMaxVersions,
    [ValidateRange(1, 128)]
    [int]$OnlineMaxCandidates,
    [ValidateRange(1, 86400)]
    [int]$OnlineCampaignTimeoutSeconds,
    [ValidateRange(0, 1)]
    [int]$OnlineParallel,
    [ValidateRange(2, 50)]
    [int]$OnlineParallelNodes,
    [ValidateRange(1, 86400)]
    [int]$OnlineParallelSeconds,
    [ValidateRange(0, 1)]
    [int]$OnlineKeepRuntimeArtifacts,
    [ValidateRange(0, 1)]
    [int]$OnlineStaticParams,
    [ValidateRange(0, 1)]
    [int]$OnlineAgtAllGateways,
    [ValidateRange(0, 1)]
    [int]$OnlineStaticPrimary,
    [ValidateRange(0, 1)]
    [int]$OnlineExperiment,
    [ValidateRange(0, 100000)]
    [int]$StopOnVulnCount,
    [switch]$DryRun,
    [switch]$Help
)

$ErrorActionPreference = "Stop"

$scriptRoot = Split-Path -Parent $PSCommandPath
$runnerPath = Join-Path $scriptRoot "scripts\wordpress\run-wordpress-phuzz.ps1"
$pluginDir = Join-Path $scriptRoot "web\applications\wordpress\_plugins"

function Show-Usage {
    Write-Host @"
Online-linked PHUZZ runner

Usage:
  .\phuzz.ps1
  .\phuzz.ps1 -PluginSlug gamipress
  .\phuzz.ps1 -Mode online-linked -PluginSlug hookphuzz-online-discovery-fixture -OnlineTimeoutSeconds 60 -OnlineMaxVersions 3
  .\phuzz.ps1 -PluginSlug gamipress -DryRun
  .\phuzz.ps1 -AllPlugins -DryRun
  .\phuzz.ps1 -AllPlugins

Online-linked is the only workflow. Zend runtime discovery is always enabled.

Options:
  -PluginSlug <slug>               Local plugin ZIP slug; no matching manual config required.
  -AllPlugins                      Run each ZIP in PLUGIN_ZIP_DIR sequentially; continue after errors.
  -Theme <slug or ZIP name>        Theme from web/applications/wordpress/_themes or bundled with WordPress; remembered per plugin.
  -DependsOn <slug[,slug]>         Plugins to install first, e.g. elementor or elementor.3.12.2; none skips the automatic check.
  -ForcePlugins                    Re-download the default plugin ZIP.
  -WebTimeoutSeconds <seconds>     WordPress readiness wait. Default: 240.
  -SeedWaitSeconds <seconds>       Live coverage snapshot wait. Default: 45.
  -OnlineTimeoutSeconds <seconds>  Initial progress window. Loader default: 120; env/CLI overrides.
  -OnlineMaxVersions <count>       Versions including v0. Default: 2.
  -OnlineMaxCandidates <count>     Candidates per campaign. Default: 32.
  -OnlineCampaignTimeoutSeconds    Total campaign budget. Default: 3600.
  -OnlineParallel <0|1>            Fuzz with several nodes after the quiet window. Default: 0.
  -OnlineParallelNodes <count>     Parallel nodes including the running worker (2-50). Default: 10.
  -OnlineParallelSeconds <seconds> Parallel phase length once all nodes run. Default: 240.
  -OnlineKeepRuntimeArtifacts <0|1> Keep finished candidates' tmpfs request/Zend artifacts. Default: 0.
  -OnlineStaticParams <0|1>  Try allowlist values that static code puts above AJAX reads Zend never saw. Default: 0.
  -OnlineAgtAllGateways <0|1>      AGT requests to all ten WordPress gateways. Default: 0.
  -OnlineStaticPrimary <0|1>       PHUZZ static configs as the primary candidate source (sets -OnlineStaticParams 1). Default: 0.
  -OnlineExperiment <0|1>          Experiment run: reset DB/tmpfs, seeded workers, evaluation.json. Default: 0.
  -StopOnVulnCount <count>         Stop after this many findings; 0 keeps fuzzing.
  -UseZendDiscovery                Accepted for existing online-linked commands; always enabled.
  -NoFollowLogs                    Accepted for existing online-linked commands; campaigns are bounded.
  phuzz.env                        Runtime settings; CLI flags override file values.
  -DryRun                          Print the delegated command without running it.
"@
}

function Get-LocalPluginSlugs {
    return @(
        foreach ($directory in @($pluginZipDir, $pluginDir)) {
            if ($directory -and (Test-Path -LiteralPath $directory -PathType Container)) {
                Get-ChildItem -LiteralPath $directory -Filter "*.zip" -File |
                    ForEach-Object { [System.IO.Path]::GetFileNameWithoutExtension($_.Name) }
            }
        }
    ) | Sort-Object -Unique
}

function Read-PluginSlug {
    $slugs = @(Get-LocalPluginSlugs)
    if ($slugs.Count -eq 0) {
        Write-Host "No local plugin ZIP found. Using default: show-all-comments-in-one-page"
        return "show-all-comments-in-one-page"
    }

    Write-Host ""
    Write-Host "Choose local WordPress plugin:"
    for ($index = 0; $index -lt $slugs.Count; $index++) {
        Write-Host ("  {0}) {1}" -f ($index + 1), $slugs[$index])
    }

    $choice = (Read-Host "Select [1-$($slugs.Count)] or press Enter for show-all-comments-in-one-page").Trim()
    if ([string]::IsNullOrWhiteSpace($choice)) {
        return "show-all-comments-in-one-page"
    }

    $selectedIndex = 0
    if (-not [int]::TryParse($choice, [ref]$selectedIndex)) {
        throw "Invalid plugin selection '$choice'. Choose a number."
    }
    if ($selectedIndex -lt 1 -or $selectedIndex -gt $slugs.Count) {
        throw "Invalid plugin selection '$choice'. Choose 1-$($slugs.Count)."
    }

    return $slugs[$selectedIndex - 1]
}

function Format-Command {
    param(
        [string]$CommandPath,
        [hashtable]$Parameters
    )

    $parts = @("&", "`"$CommandPath`"")
    foreach ($key in $Parameters.Keys) {
        $value = $Parameters[$key]
        if ($value -is [switch] -or $value -is [bool]) {
            if ($value) {
                $parts += "-$key"
            }
        } else {
            $parts += "-$key"
            $parts += "$value"
        }
    }
    return ($parts -join " ")
}

if ($Help) {
    Show-Usage
    exit 0
}

$settingsReaderPath = Join-Path $scriptRoot "scripts\wordpress\read-phuzz-env.ps1"
if (-not (Test-Path -LiteralPath $settingsReaderPath -PathType Leaf)) {
    throw "Missing PHUZZ settings reader: $settingsReaderPath"
}
. $settingsReaderPath
$runtimeSettings = Resolve-PhuzzRuntimeSettings -Path (Join-Path $scriptRoot "phuzz.env") -BoundParameters $PSBoundParameters
$pluginZipDir = $runtimeSettings["PluginZipDirectory"]
$OnlineTimeoutSeconds = $runtimeSettings["OnlineTimeoutSeconds"]
$OnlineMaxVersions = $runtimeSettings["OnlineMaxVersions"]
$OnlineMaxCandidates = $runtimeSettings["OnlineMaxCandidates"]
$OnlineCampaignTimeoutSeconds = $runtimeSettings["OnlineCampaignTimeoutSeconds"]
$OnlineParallel = $runtimeSettings["OnlineParallel"]
$OnlineParallelNodes = $runtimeSettings["OnlineParallelNodes"]
$OnlineParallelSeconds = $runtimeSettings["OnlineParallelSeconds"]
$OnlineKeepRuntimeArtifacts = $runtimeSettings["OnlineKeepRuntimeArtifacts"]
$OnlineStaticParams = $runtimeSettings["OnlineStaticParams"]
$OnlineAgtAllGateways = $runtimeSettings["OnlineAgtAllGateways"]
$OnlineStaticPrimary = $runtimeSettings["OnlineStaticPrimary"]
$OnlineExperiment = $runtimeSettings["OnlineExperiment"]
$StopOnVulnCount = $runtimeSettings["StopOnVulnCount"]

if ($AllPlugins -and $PSBoundParameters.ContainsKey("PluginSlug")) {
    throw "Use either -AllPlugins or -PluginSlug, not both."
}
if ($AllPlugins -and $Theme) {
    throw "Use -Theme with one plugin, not with -AllPlugins."
}
if ($AllPlugins -and $DependsOn) {
    throw "Use -DependsOn with one plugin, not with -AllPlugins."
}

$UseZendDiscovery = $true
$interactive = -not ($PSBoundParameters.ContainsKey("Mode") -or $PSBoundParameters.ContainsKey("PluginSlug") -or $DryRun)

if (-not $AllPlugins -and -not $PSBoundParameters.ContainsKey("PluginSlug")) {
    if ($interactive) {
        $PluginSlug = Read-PluginSlug
    } else {
        $PluginSlug = "show-all-comments-in-one-page"
    }
}

if (-not (Test-Path -LiteralPath $runnerPath)) {
    throw "Missing WordPress PHUZZ runner: $runnerPath"
}

$runnerParams = [ordered]@{
    PluginSlug = $PluginSlug
    WebTimeoutSeconds = $WebTimeoutSeconds
    SeedWaitSeconds = $SeedWaitSeconds
    StopOnVulnCount = $StopOnVulnCount
}
if ($Theme) {
    $runnerParams["Theme"] = $Theme
}
if ($DependsOn) {
    $runnerParams["DependsOn"] = $DependsOn -join ","
}
if ($ForcePlugins) {
    $runnerParams["ForcePlugins"] = $true
}
if ($NoFollowLogs) {
    $runnerParams["NoFollowLogs"] = $true
}

$runnerParams["UseZendDiscovery"] = $true
$runnerParams["OnlineTimeoutSeconds"] = $OnlineTimeoutSeconds
$runnerParams["OnlineMaxVersions"] = $OnlineMaxVersions
$runnerParams["OnlineMaxCandidates"] = $OnlineMaxCandidates
$runnerParams["OnlineCampaignTimeoutSeconds"] = $OnlineCampaignTimeoutSeconds
$runnerParams["OnlineParallel"] = $OnlineParallel
$runnerParams["OnlineParallelNodes"] = $OnlineParallelNodes
$runnerParams["OnlineParallelSeconds"] = $OnlineParallelSeconds
$runnerParams["OnlineKeepRuntimeArtifacts"] = $OnlineKeepRuntimeArtifacts
$runnerParams["OnlineStaticParams"] = $OnlineStaticParams
$runnerParams["OnlineAgtAllGateways"] = $OnlineAgtAllGateways
$runnerParams["OnlineStaticPrimary"] = $OnlineStaticPrimary
$runnerParams["OnlineExperiment"] = $OnlineExperiment

if ($AllPlugins) {
    $batchDirectory = if ($pluginZipDir) { $pluginZipDir } else { $pluginDir }
    if (-not (Test-Path -LiteralPath $batchDirectory -PathType Container)) {
        throw "Plugin ZIP folder does not exist: $batchDirectory"
    }
    $archives = @(Get-ChildItem -LiteralPath $batchDirectory -Filter "*.zip" -File | Sort-Object Name)
    if ($archives.Count -eq 0) {
        throw "No plugin ZIP found in: $batchDirectory"
    }

    $runnerParams["NoComparePrompt"] = $true
    $runnerParams["NoDependencyPrompt"] = $true
    $needTheme = @()
    $needPlugin = @()
    $failed = 0
    $completed = 0
    Write-Host "Plugin batch folder: $batchDirectory"
    for ($index = 0; $index -lt $archives.Count; $index++) {
        $runnerParams["PluginSlug"] = [System.IO.Path]::GetFileNameWithoutExtension($archives[$index].Name)
        Write-Host ("[{0}/{1}] {2}" -f ($index + 1), $archives.Count, $archives[$index].Name)
        Write-Host ("  " + (Format-Command -CommandPath $runnerPath -Parameters $runnerParams))
        if ($DryRun) {
            continue
        }
        try {
            $global:LASTEXITCODE = 0
            & $runnerPath @runnerParams
            if ($LASTEXITCODE -ne 0) {
                throw "Runner returned exit code $LASTEXITCODE"
            }
            $completed++
            Write-Host "Run completed: $($runnerParams['PluginSlug'])"
        } catch {
            $failed++
            if ($_.Exception.Data.Contains("PhuzzTheme")) {
                $themeSlug = $_.Exception.Data["PhuzzTheme"]
                $needTheme += "  .\phuzz.ps1 -PluginSlug $($runnerParams['PluginSlug']) -Theme $(if ($themeSlug) { $themeSlug } else { '<theme>' })"
            }
            if ($_.Exception.Data.Contains("PhuzzRequiredPlugin")) {
                $needPlugin += "  $($runnerParams['PluginSlug']) needs $($_.Exception.Data['PhuzzRequiredPlugin'])"
            }
            Write-Host "Run failed: $($runnerParams['PluginSlug']): $($_.Exception.Message)" -ForegroundColor Red
        }
    }
    if (-not $DryRun) {
        Write-Host "Batch finished: $completed completed, $failed failed. Completed runs are not a fuzzing PASS."
        if ($needTheme.Count -gt 0) {
            Write-Host "Plugins that need a theme (put the ZIP in web/applications/wordpress/_themes, or run the command and choose download):" -ForegroundColor Yellow
            $needTheme | ForEach-Object { Write-Host $_ }
        }
        if ($needPlugin.Count -gt 0) {
            Write-Host "Plugins that need another plugin (put its ZIP in web/applications/wordpress/_plugins/required, or run .\phuzz.ps1 -PluginSlug <slug> and choose download):" -ForegroundColor Yellow
            $needPlugin | ForEach-Object { Write-Host $_ }
        }
    }
    if ($failed -gt 0) { exit 1 }
    exit 0
}

Write-Host "Delegating to WordPress PHUZZ runner:"
Write-Host ("  " + (Format-Command -CommandPath $runnerPath -Parameters $runnerParams))

if ($DryRun) {
    exit 0
}

& $runnerPath @runnerParams
if ($LASTEXITCODE -ne $null -and $LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
