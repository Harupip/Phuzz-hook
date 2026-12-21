# PHUZZ old configs of the ZIP being run: the comparison prompt at the end and, with ONLINE_STATIC_PRIMARY=1, the
# primary candidate source. A failure never stops the run; <OutputDir>.status.json says how generation ended
# (ok / failed / no_input) so the campaign never reads a failed step as "no hooks".
function New-PhuzzOldConfigs {
    param(
        [Parameter(Mandatory)][string]$ScriptRoot,
        [Parameter(Mandatory)][string]$PluginZip,
        [Parameter(Mandatory)][string]$OutputDir
    )

    $statusPath = "$OutputDir.status.json"
    $status = "ok"
    $reason = ""
    if (-not (Test-Path -LiteralPath $PluginZip -PathType Leaf)) {
        Write-Host "Continuing without PHUZZ old configs: plugin ZIP not found: $PluginZip"
        $status = "no_input"
        $reason = "plugin ZIP not found"
    } else {
        Write-Host "Generating PHUZZ old configs from $PluginZip"
        Push-Location $ScriptRoot
        try {
            $output = @(python -m fuzzer.config_comparison.phuzz_generate --zip $PluginZip --output $OutputDir)
            $output | ForEach-Object { Write-Host $_ }
            if ($LASTEXITCODE -ne 0) {
                Write-Host "Continuing without PHUZZ old configs for this ZIP."
                $status = "failed"
                $reason = if ($output.Count -gt 0) { [string]$output[-1] } else { "exit code $LASTEXITCODE" }
            }
        } catch {
            # No python, or PowerShell 7 with $PSNativeCommandUseErrorActionPreference turning exit code 1 into an exception.
            Write-Host "Continuing without PHUZZ old configs for this ZIP: $($_.Exception.Message)"
            $status = "failed"
            $reason = [string]$_.Exception.Message
        } finally {
            Pop-Location
            $global:LASTEXITCODE = 0
        }
    }
    $parent = Split-Path -Parent $statusPath
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    [IO.File]::WriteAllText($statusPath, (@{ status = $status; reason = $reason } | ConvertTo-Json -Compress))
}

function Invoke-OnlineLinked {
    param(
        [Parameter(Mandatory)][string]$ScriptRoot,
        [Parameter(Mandatory)][string]$PluginSlug,
        [Parameter(Mandatory)][string]$LegacyRunId,
        [Parameter(Mandatory)][string]$SuggestedSeedsPath,
        [Parameter(Mandatory)][string]$BootstrapConfig,
        [Parameter(Mandatory)][string]$CallbackRegistry,
        [Parameter(Mandatory)][string]$Service,
        [Parameter(Mandatory)][int]$OnlineTimeoutSeconds,
        [Parameter(Mandatory)][int]$OnlineMaxVersions,
        [Parameter(Mandatory)][int]$OnlineMaxCandidates,
        [Parameter(Mandatory)][int]$OnlineCampaignTimeoutSeconds,
        [int]$OnlineParallel = 0,
        [int]$OnlineParallelNodes = 10,
        [int]$OnlineParallelSeconds = 240,
        [int]$OnlineKeepRuntimeArtifacts = 0,
        [string]$OnlineStaticParamsZip = "",
        [bool]$OnlineComparePrompt = $false,
        [string]$OnlineCompareReferencesDir = "",
        [string]$PhuzzOldConfigsDir = "",
        [string]$StaticPrimaryConfigsDir = "",
        [bool]$Experiment = $false,
        [string]$PluginZip = "",
        [string]$AgtReportPath = "",
        [string]$RunConditionsPath = "",
        [Parameter(Mandatory)][string]$OverridePath,
        [Parameter(Mandatory)][string[]]$ComposeArgs
    )

    $fuzzerRoot = Join-Path $ScriptRoot "fuzzer"
    foreach ($path in @((Join-Path $fuzzerRoot "online_linked\__main__.py"), $SuggestedSeedsPath, $CallbackRegistry)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Missing online-linked input or entrypoint: $path"
        }
    }
    $onlineLinkedArgs = @(
        "-m", "online_linked",
        "--suggested-seeds", $SuggestedSeedsPath,
        "--bootstrap-config", $BootstrapConfig,
        "--config-root", (Join-Path $fuzzerRoot "configs"),
        "--output-root", (Join-Path $fuzzerRoot "output"),
        "--plugin-slug", $PluginSlug,
        "--legacy-run-id", $LegacyRunId,
        "--callback-registry", $CallbackRegistry,
        "--max-seconds", "$OnlineTimeoutSeconds",
        "--max-versions", "$OnlineMaxVersions",
        "--max-candidates", "$OnlineMaxCandidates",
        "--campaign-seconds", "$OnlineCampaignTimeoutSeconds",
        "--parallel-nodes", "$OnlineParallelNodes",
        "--parallel-seconds", "$OnlineParallelSeconds",
        "--sync-registry",
        "--service", $Service
    )
    if ($OnlineParallel -eq 1) {
        $onlineLinkedArgs += "--parallel"
    }
    if ($OnlineKeepRuntimeArtifacts -eq 1) {
        $onlineLinkedArgs += "--keep-runtime-artifacts"
    }
    if ($OnlineStaticParamsZip) {
        $onlineLinkedArgs += @("--static-params-zip", $OnlineStaticParamsZip)
    }
    # Phase-1 flags are added only when set, so a run with every option off keeps today's arguments.
    if ($StaticPrimaryConfigsDir) {
        $onlineLinkedArgs += @("--static-primary-configs", $StaticPrimaryConfigsDir)
    }
    if ($Experiment) {
        $onlineLinkedArgs += "--experiment"
    }
    if ($PluginZip) {
        $onlineLinkedArgs += @("--plugin-zip", $PluginZip)
    }
    if ($AgtReportPath) {
        $onlineLinkedArgs += @("--agt-report", $AgtReportPath)
    }
    if ($RunConditionsPath) {
        $onlineLinkedArgs += @("--run-conditions", $RunConditionsPath)
    }

    $previousComposeFile = $env:COMPOSE_FILE
    $previousPythonPath = $env:PYTHONPATH
    Push-Location $ScriptRoot
    try {
        Write-Host "Stopping bootstrap fuzzer before immutable online-linked v0 starts"
        & $ComposeArgs[0] $ComposeArgs[1..($ComposeArgs.Count - 1)] stop --timeout 30 $Service
        if ($LASTEXITCODE -ne 0) {
            throw "Could not stop bootstrap fuzzer before online-linked starts."
        }
        $env:COMPOSE_FILE = "docker-compose.yml;$OverridePath"
        $env:PYTHONPATH = $fuzzerRoot
        if ($previousPythonPath) {
            $env:PYTHONPATH += [IO.Path]::PathSeparator + $previousPythonPath
        }
        Write-Host "Starting bounded online-linked Zend discovery"
        python @onlineLinkedArgs
        $onlineLinkedExitCode = $LASTEXITCODE
    } finally {
        if ($null -eq $previousComposeFile) {
            Remove-Item Env:COMPOSE_FILE -ErrorAction SilentlyContinue
        } else {
            $env:COMPOSE_FILE = $previousComposeFile
        }
        if ($null -eq $previousPythonPath) {
            Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
        } else {
            $env:PYTHONPATH = $previousPythonPath
        }
        Pop-Location
    }

    $statePath = Join-Path (Join-Path (Join-Path $fuzzerRoot "output\online-linked") $LegacyRunId) "batch-state.json"
    Write-Host "Online-linked state: $statePath"
    if ($onlineLinkedExitCode -ne 0) {
        throw "Online-linked Zend discovery failed. See $statePath"
    }
    if ($OnlineComparePrompt) {
        Push-Location $ScriptRoot
        try {
            $compareArgs = @("-m", "fuzzer.config_comparison.online_linked", "--prompt-batch", (Split-Path -Parent $statePath))
            if (-not [string]::IsNullOrWhiteSpace($OnlineCompareReferencesDir)) {
                $compareArgs += @("--references-root", $OnlineCompareReferencesDir)
            }
            if ($PhuzzOldConfigsDir) {
                $compareArgs += @("--generated-configs", $PhuzzOldConfigsDir)
            }
            python @compareArgs
            if ($LASTEXITCODE -ne 0) {
                Write-Host "Config comparison returned exit code $LASTEXITCODE. Online-linked discovery status is unchanged."
            }
        } catch {
            # PowerShell 7 with $PSNativeCommandUseErrorActionPreference turns that exit code into an exception.
            Write-Host "Config comparison failed: $($_.Exception.Message) Online-linked discovery status is unchanged."
        } finally {
            Pop-Location
            $global:LASTEXITCODE = $onlineLinkedExitCode
        }
    }
}

# Static primary brings its own report (scope fixed 2026-12-21): --experiment with the run's plugin ZIP and
# run_conditions.json, plus the AGT report when AGT ran. Off returns nothing, so the campaign gets today's arguments.
function Get-StaticPrimaryOnlineLinkedParameters {
    param(
        [int]$StaticPrimary,
        [int]$AgtAllGateways,
        [string]$StaticConfigsDir,
        [string]$PluginZip,
        [string]$RunConditionsPath,
        [string]$AgtReportPath
    )

    if ($StaticPrimary -ne 1) {
        return @{}
    }
    $parameters = @{
        StaticPrimaryConfigsDir = $StaticConfigsDir
        Experiment = $true
        PluginZip = $PluginZip
        RunConditionsPath = $RunConditionsPath
    }
    if ($AgtAllGateways -eq 1) {
        $parameters["AgtReportPath"] = $AgtReportPath
    }
    return $parameters
}

# What the report's run was: same ZIP and code, whether the environment was reset, tmpfs use at the start and
# which options were on. A value that cannot be read is null, never a guess.
function Write-PhuzzRunConditions {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ScriptRoot,
        [Parameter(Mandatory)][string]$PluginZip,
        [bool]$EnvironmentReset,
        [int]$AgtAllGateways,
        [int]$StaticPrimary,
        [Parameter(Mandatory)][string[]]$ComposeArgs
    )

    $commit = $null
    try {
        $output = @(git -C $ScriptRoot rev-parse HEAD 2>$null)
        if ($LASTEXITCODE -eq 0 -and $output.Count -gt 0) { $commit = ([string]$output[-1]).Trim() }
    } catch {
    }
    $tmpfsPercent = $null
    try {
        $output = @(& $ComposeArgs[0] $ComposeArgs[1..($ComposeArgs.Count - 1)] exec -T web df -P /shared-tmpfs 2>$null)
        if ($LASTEXITCODE -eq 0 -and $output.Count -gt 0) {
            $fields = ([string]$output[-1]).Trim() -split "\s+"
            if ($fields.Count -ge 5 -and $fields[4] -match "^(\d+)%$") { $tmpfsPercent = [double]$Matches[1] }
        }
    } catch {
    }
    $global:LASTEXITCODE = 0
    $conditions = [ordered]@{
        zip_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $PluginZip).Hash.ToLowerInvariant()
        code_commit = $commit
        environment_reset = $EnvironmentReset
        tmpfs_percent_start = $tmpfsPercent
        arm = [ordered]@{ agt_all_gateways = $AgtAllGateways; static_primary = $StaticPrimary }
    }
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    [IO.File]::WriteAllText($Path, ($conditions | ConvertTo-Json -Depth 4), [Text.UTF8Encoding]::new($false))
}

# AGT over the nine gateways other than admin-ajax (spec 2026-12-18 section 3). The wp-admin pages need a login:
# init.sh installs WordPress with admin/admin, the user the replay override acts as (user 1). The password only
# travels through the environment. A failed step is a warning: the campaign reads a missing report as AGT failure.
function Invoke-PhuzzAgtGateways {
    param(
        [Parameter(Mandatory)][string]$ScriptRoot,
        [Parameter(Mandatory)][string]$ReportPath,
        [Parameter(Mandatory)][string[]]$ComposeArgs,
        [string]$BaseUrl = "http://localhost:8080"
    )

    $webContainerId = ""
    try {
        $webContainerId = ([string](& $ComposeArgs[0] $ComposeArgs[1..($ComposeArgs.Count - 1)] ps -q web)).Trim()
    } catch {
    }
    Write-Host "Sending AGT requests to the WordPress gateways"
    $env:HOOKPHUZZ_AGT_PASSWORD = "admin"
    Push-Location $ScriptRoot
    try {
        python -m fuzzer.discovery.wordpress.agt_gateways --base-url $BaseUrl --report $ReportPath `
            --login-user admin --login-password-env HOOKPHUZZ_AGT_PASSWORD --web-container $webContainerId
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "AGT gateway step failed (exit code $LASTEXITCODE); the run continues."
        }
    } catch {
        Write-Warning "AGT gateway step failed: $($_.Exception.Message); the run continues."
    } finally {
        Remove-Item Env:HOOKPHUZZ_AGT_PASSWORD -ErrorAction SilentlyContinue
        Pop-Location
        $global:LASTEXITCODE = 0
    }
}

# With ONLINE_AGT_ALL_GATEWAYS=1, AGT replaces the REST bootstrap request. admin-ajax keeps its own step
# (POST, no redirect follow, retries) in both cases.
function Invoke-PhuzzGatewayBootstrap {
    param(
        [int]$AgtAllGateways,
        [Parameter(Mandatory)][string]$ScriptRoot,
        [string]$AgtReportPath,
        [Parameter(Mandatory)][string[]]$ComposeArgs
    )

    if ($AgtAllGateways -eq 1) {
        Invoke-PhuzzAgtGateways -ScriptRoot $ScriptRoot -ReportPath $AgtReportPath -ComposeArgs $ComposeArgs
    } else {
        Invoke-ZendRestRouteBootstrap -Url "http://localhost:8080/?rest_route=/"
    }
    Invoke-ZendAdminAjaxBootstrap -Url "http://localhost:8080"
}

# A static-primary run starts on an empty WordPress database and an empty shared-tmpfs; a normal run keeps the
# database as today. Removing the db container with -v deletes its anonymous volume, i.e. the whole database
# (no backup); init.sh installs WordPress again when web starts. A failed step stops the run rather than let it
# report a clean start on the old database. Returns whether the environment was reset.
function Reset-PhuzzStaticPrimaryEnvironment {
    param(
        [int]$StaticPrimary,
        [Parameter(Mandatory)][string[]]$ComposeArgs
    )

    if ($StaticPrimary -ne 1) {
        return $false
    }
    $steps = @(
        @{ Name = "remove the db container and its anonymous volume"; Args = @("rm", "-s", "-f", "-v", "db") },
        @{ Name = "empty shared-tmpfs"; Args = @("run", "--rm", "--no-deps", "-T", "--entrypoint", "sh", "web", "-c", "find /shared-tmpfs -mindepth 1 -delete") }
    )
    foreach ($step in $steps) {
        Write-Host "Resetting the environment for a static-primary run: $($step.Name)"
        try {
            $commandArgs = @($ComposeArgs[1..($ComposeArgs.Count - 1)]) + @($step.Args)
            & $ComposeArgs[0] @commandArgs | Out-Host
            $code = $LASTEXITCODE
        } catch {
            throw "ENVIRONMENT_RESET_FAILED: $($step.Name): $($_.Exception.Message). The run stops instead of using the old database."
        }
        if ($code -ne 0) {
            throw "ENVIRONMENT_RESET_FAILED: $($step.Name) exited with code $code. The run stops instead of using the old database."
        }
    }
    return $true
}
