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
        [int]$ExperimentSeed = 0,
        [string]$PluginZip = "",
        [string]$AgtReportPath = "",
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
    if ($ExperimentSeed -ne 0) {
        $onlineLinkedArgs += @("--experiment-seed", "$ExperimentSeed")
    }
    if ($PluginZip) {
        $onlineLinkedArgs += @("--plugin-zip", $PluginZip)
    }
    if ($AgtReportPath) {
        $onlineLinkedArgs += @("--agt-report", $AgtReportPath)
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
