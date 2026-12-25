[CmdletBinding()]
param(
    [ValidatePattern('^[a-zA-Z0-9_.-]+$')]
    [string]$PluginSlug = "show-all-comments-in-one-page",
    [ValidatePattern('^[a-zA-Z0-9_.() -]*$')]
    [string]$Theme = "",
    [ValidatePattern('^[a-zA-Z0-9_., -]*$')]
    [string]$DependsOn = "",
    [switch]$NoDependencyPrompt,
    [switch]$ForcePlugins,
    [switch]$NoFollowLogs,
    [switch]$NoComparePrompt,
    [switch]$UseZendDiscovery,
    [ValidatePattern('^[a-zA-Z0-9_./-]+$')]
    [string]$BootstrapConfigSlug = "",
    [ValidateRange(1, 86400)]
    [int]$WebTimeoutSeconds = 240,
    [ValidateRange(1, 86400)]
    [int]$SeedWaitSeconds = 45,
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
    [ValidateRange(0, 100000)]
    [int]$StopOnVulnCount
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $PSCommandPath
$scriptRoot = (Resolve-Path -LiteralPath (Join-Path $scriptDir "..\..")).Path
$settingsReaderPath = Join-Path $scriptDir "read-phuzz-env.ps1"
if (-not (Test-Path -LiteralPath $settingsReaderPath -PathType Leaf)) {
    throw "Missing PHUZZ settings reader: $settingsReaderPath"
}
. $settingsReaderPath
. (Join-Path $scriptDir "wordpress-theme.ps1")
. (Join-Path $scriptDir "wordpress-required-plugins.ps1")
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
$StopOnVulnCount = $runtimeSettings["StopOnVulnCount"]
$pluginScript = Join-Path $scriptRoot "web\applications\wordpress\_plugins\download-plugins.ps1"
$fuzzerService = "fuzzer-wordpress-plugin"
$webUrl = "http://localhost:8080/"

$UseZendDiscovery = $true
if (-not $BootstrapConfigSlug) {
    $BootstrapConfigSlug = "wordpress/bootstrap-generated"
}

function Get-ComposeArgs {
    param([string]$OverridePath)

    return @("docker", "compose", "-f", "docker-compose.yml", "-f", $OverridePath)
}

function Invoke-Compose {
    param(
        [string[]]$ComposeArgs,
        [string[]]$AdditionalArgs
    )

    & $ComposeArgs[0] $ComposeArgs[1..($ComposeArgs.Count - 1)] @AdditionalArgs
    if ($LASTEXITCODE -ne 0) {
        throw "docker compose command failed: $($AdditionalArgs -join ' ')"
    }
}

function Reset-ZendRuntimeArtifacts {
    param([string[]]$ComposeArgs)

    $resetCommand = @"
set -eu
rm -rf -- /shared-tmpfs/hook-coverage /shared-tmpfs/fuzzer-findings /shared/opcode-events /shared/hookphuzz-callback-registry.json
mkdir -p /shared-tmpfs/hook-coverage/requests /shared-tmpfs/fuzzer-findings /shared/opcode-events
chown -R www-data:www-data /shared-tmpfs/hook-coverage /shared-tmpfs/fuzzer-findings /shared/opcode-events
"@
    # Windows checkouts must not pass CRLF shell commands to the Linux container.
    $resetCommand = $resetCommand.Replace("`r`n", "`n")
    Write-Host "Resetting Zend runtime artifacts for this campaign"
    Invoke-Compose -ComposeArgs $ComposeArgs -AdditionalArgs @("exec", "-T", "web", "sh", "-lc", $resetCommand)
}

function New-PluginOverrideFile {
    param(
        [string]$PluginSlug,
        [string]$BootstrapConfigSlug,
        [string]$LegacyRunId = "",
        [switch]$UseZendDiscovery,
        [int]$StopOnVulnCount = 0,
        $Theme = $null,
        [object[]]$RequiredPlugins = @()
    )

    $path = Join-Path $env:TEMP ("phuzz-{0}.override.yml" -f $PluginSlug)
    $content = @(
        "services:"
        "  web:"
        "    environment:"
        "      FUZZER_COVERAGE_PATH: /var/www/html/wp-content/plugins/$PluginSlug/"
        "      WP_TARGET_PLUGIN: $PluginSlug"
    )
    if ($Theme) {
        $content += "      WP_THEME: $($Theme.Slug)"
        if ($Theme.Zip) {
            $content += "      WP_THEME_ZIP: $(ConvertTo-Json -InputObject $Theme.Zip -Compress)"
        }
    }
    if ($RequiredPlugins.Count -gt 0) {
        $content += "      WP_REQUIRED_PLUGIN_ZIPS: $(ConvertTo-Json -InputObject (@($RequiredPlugins.Path) -join '|') -Compress)"
    }
    if ($UseZendDiscovery) {
        $content += @(
            "    build:"
            "      context: ../.."
            "      dockerfile: phuzz-main/code/web/Dockerfile.zend"
            "    volumes:"
            "      - ./web/applications:/applications/"
            "      - shared-tmpfs:/shared-tmpfs"
            "      - shared-tmpfs:/shared"
        )
    }
    # Keep the preferred archives separate so Docker cannot create fallback ZIP placeholders.
    if ($pluginZipDir -and (Test-Path -LiteralPath $pluginZipDir -PathType Container)) {
        $source = ConvertTo-Json -InputObject ($pluginZipDir.Replace('\', '/').Replace('$', '$$')) -Compress
        $content += @(
            "      - type: bind"
            "        source: $source"
            "        target: /plugin-zips"
            "        read_only: true"
        )
    }
    $content += @(
        "  ${fuzzerService}:"
        "    environment:"
        "      FUZZER_CONFIG: $BootstrapConfigSlug"
        "      HOOKPHUZZ_STOP_ON_VULN: $StopOnVulnCount"
    )
    if ($LegacyRunId) {
        $content += "      HOOKPHUZZ_LEGACY_RUN_ID: $LegacyRunId"
    }
    if ($UseZendDiscovery) {
        $content += @(
            "      HOOKPHUZZ_CMPLOG: 1"
            "    volumes:"
            "      - shared-tmpfs:/shared"
        )
    }
    [System.IO.File]::WriteAllLines($path, [string[]]$content, [System.Text.UTF8Encoding]::new($false))
    return $path
}

function Assert-PathExists {
    param(
        [string]$Path,
        [string]$Hint
    )

    if (-not (Test-Path $Path)) {
        throw "Missing required file: $Path`n$Hint"
    }
}

function Start-WordPressWithTheme {
    # Starts db and web, then checks the plugin. A missing theme gets one restart with that theme.
    param(
        [string]$ScriptRoot,
        [string]$PluginSlug,
        [string]$Theme,
        [switch]$NoPrompt,
        [string[]]$ComposeArgs,
        [hashtable]$OverrideParameters,
        [int]$TimeoutSeconds
    )

    $selected = if ($Theme) {
        Resolve-PhuzzTheme -ScriptRoot $ScriptRoot -Slug $Theme -Reason "-Theme $Theme" -NoPrompt:$NoPrompt
    } else {
        Get-PhuzzPluginTheme -ScriptRoot $ScriptRoot -PluginSlug $PluginSlug
    }

    foreach ($attempt in 1, 2) {
        $null = New-PluginOverrideFile @OverrideParameters -Theme $selected
        Write-Host "Starting db and web containers (theme: $(if ($selected) { $selected.Slug } else { 'WordPress default' }))"
        Invoke-Compose -ComposeArgs $ComposeArgs -AdditionalArgs @("up", "-d", "db")
        # init.sh sets the theme and plugins only when the container starts, and Docker may keep an unchanged one running.
        Invoke-Compose -ComposeArgs $ComposeArgs -AdditionalArgs @("up", "-d", "web", "--build", "--force-recreate")

        Write-Host "Waiting for WordPress to answer with HTTP 200"
        $webError = $null
        try {
            Wait-ForWebReady -Url $webUrl -TimeoutSeconds $TimeoutSeconds
        } catch {
            $webError = $_.Exception.Message
        }

        try {
            $state = Get-PhuzzPluginStartState -ComposeArgs $ComposeArgs -PluginSlug $PluginSlug -RequiredPlugins @($OverrideParameters["RequiredPlugins"] | ForEach-Object { $_.Slug })
        } catch {
            if ($webError) { throw $webError }
            throw
        }
        if ($selected -and $state.Theme -and $state.Theme -ne $selected.Slug) {
            throw (New-PhuzzThemeError -Slug $selected.Slug -Message "Theme '$($selected.Slug)' could not be activated; WordPress still uses '$($state.Theme)'. See: docker compose logs web")
        }
        if (-not $webError -and $state.InactiveRequired) {
            throw "Required plugin '$($state.InactiveRequired -join "', '")' could not be activated; $PluginSlug would miss hooks. See: docker compose logs web"
        }
        if (-not $webError -and $state.Active) {
            $mentioned = Find-PhuzzMentionedTheme -Text $state.Mentions
            if ($mentioned -and (-not $selected -or $selected.Slug -ne $mentioned)) {
                Write-Host "Warning: $PluginSlug refers to theme '$mentioned'. If hooks are missing from the results, run again with -Theme $mentioned" -ForegroundColor Yellow
            }
            if ($selected) {
                Save-PhuzzPluginTheme -ScriptRoot $ScriptRoot -PluginSlug $PluginSlug -Theme $selected
            }
            return
        }

        $required = Find-PhuzzRequiredTheme -Text $state.Message
        if (-not $required.Needed) {
            if ($webError) { throw $webError }
            Write-Host "Warning: plugin $PluginSlug is not active. If it needs another plugin, run again with -DependsOn <slug>. Original message: $($state.Message)" -ForegroundColor Yellow
            return
        }

        Write-Host "Plugin $PluginSlug cannot run without theme: $(if ($required.Slug) { $required.Slug } else { 'name not recognised' })" -ForegroundColor Yellow
        Write-Host "Original message: $($state.Message)"
        if ($attempt -eq 2) {
            throw (New-PhuzzThemeError -Slug $required.Slug -Message "Plugin $PluginSlug still does not run with theme '$($selected.Slug)'. Original message: $($state.Message)")
        }
        $selected = Resolve-PhuzzTheme -ScriptRoot $ScriptRoot -Slug $required.Slug -Reason $state.Message -NoPrompt:$NoPrompt
        Write-Host "Running again with theme $($selected.Slug)"
    }
}

function Wait-ForWebReady {
    param(
        [string]$Url,
        [int]$TimeoutSeconds
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)

    while ((Get-Date) -lt $deadline) {
        try {
            $response = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 10
            if ($response.StatusCode -eq 200) {
                Write-Host "Web is ready: $Url"
                return
            }
        } catch {
            Start-Sleep -Seconds 5
            continue
        }

        Start-Sleep -Seconds 5
    }

    throw "Timed out waiting for $Url to return HTTP 200 within $TimeoutSeconds seconds."
}

function Invoke-ZendRestRouteBootstrap {
    param([string]$Url)

    try {
        $response = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 20
        if ($response.StatusCode -ge 200 -and $response.StatusCode -lt 500) {
            Write-Host "Zend REST route bootstrap completed: $Url status=$($response.StatusCode)"
            return
        }
    } catch {
        throw "Zend REST route bootstrap failed for ${Url}: $($_.Exception.Message)"
    }

    throw "Zend REST route bootstrap failed for ${Url}: unexpected HTTP status $($response.StatusCode)"
}

function Invoke-ZendAdminAjaxBootstrap {
    param([string]$Url)

    # Only admin-ajax.php sets DOING_AJAX and then fires admin_init, so plugins that register
    # wp_ajax_* hooks only for AJAX requests do it here. The unknown action ends with 400 "0".
    $endpoint = "$Url/wp-admin/admin-ajax.php"
    # A freshly activated plugin may redirect the first requests to its welcome pages and exit inside
    # admin_init. Following it skips the hooks (and http://web/ is unknown here), so send the probe again.
    foreach ($attempt in 1..6) {
        $statusCode = $null
        try {
            $response = Invoke-WebRequest `
                -Uri $endpoint `
                -Method Post `
                -Body @{ action = "hookphuzz_registry_probe" } `
                -UseBasicParsing `
                -MaximumRedirection 0 `
                -ErrorAction SilentlyContinue `
                -TimeoutSec 30
            $statusCode = [int]$response.StatusCode
        } catch {
            if ($_.Exception.Response) {
                try { $statusCode = [int]$_.Exception.Response.StatusCode } catch {}
            }
            if ($null -eq $statusCode) {
                throw "Zend admin-ajax bootstrap failed for ${endpoint}: $($_.Exception.Message)"
            }
        }
        if ($statusCode -lt 300 -or $statusCode -ge 400) {
            break
        }
    }
    if ($statusCode -ge 300 -and $statusCode -lt 400) {
        Write-Warning "Zend admin-ajax bootstrap still got a redirect (status=$statusCode) from ${endpoint} after $attempt requests; hooks registered after the redirect are missing from the registry."
        return
    }
    if ($statusCode -ge 500) {
        Write-Warning "Zend admin-ajax bootstrap got status=$statusCode from ${endpoint}; hooks a plugin registers after the error are missing from the registry."
        return
    }
    Write-Host "Zend admin-ajax bootstrap completed: $endpoint status=$statusCode"
}

function Export-LiveSeedSuggestions {
    param(
        [string]$ScriptRoot,
        [int]$WaitSeconds,
        [string[]]$ComposeArgs,
        [string]$OutputDir
    )

    $webContainerId = (& $ComposeArgs[0] $ComposeArgs[1..($ComposeArgs.Count - 1)] ps -q web).Trim()
    if (-not $webContainerId) {
        throw "Could not resolve the running web container for seed export."
    }
    $coverageFileInContainer = "/shared-tmpfs/hook-coverage/total_coverage.json"
    $coverageSnapshot = Join-Path $OutputDir "runtime_coverage_snapshot.json"
    $zendRuntimeExportCli = Join-Path $ScriptRoot "fuzzer\cli\export_zend_seeds.py"
    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    $snapshotReady = $false

    Write-Host "Waiting for live hook coverage snapshot to export suggested seeds"
    while ((Get-Date) -lt $deadline) {
        try {
            $snapshot = docker exec $webContainerId sh -c "cat $coverageFileInContainer" 2>$null
            if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($snapshot)) {
                $snapshot | Set-Content -Path $coverageSnapshot -Encoding UTF8
                New-Item -ItemType Directory -Path $outputDir -Force | Out-Null
                $snapshotReady = $true
                break
            }
        } catch {
        }

        Start-Sleep -Seconds 5
    }

    if (-not $snapshotReady) {
        throw "Timed out waiting for live hook coverage snapshot at $coverageFileInContainer."
    }

    python $zendRuntimeExportCli --coverage-file $coverageSnapshot --output-dir $OutputDir
    if ($LASTEXITCODE -ne 0) {
        throw "Seed export failed."
    }
}

function Initialize-ZendCallbackRegistry {
    param(
        [string]$ScriptRoot,
        [string]$PluginSlug,
        [string]$SeedOutputDir,
        [string]$LegacyRunId,
        [string[]]$ComposeArgs
    )

    $bridgeWorkDir = Join-Path (Join-Path $SeedOutputDir "zend-bridge") $LegacyRunId
    $registryPath = Join-Path $bridgeWorkDir "hookphuzz-callback-registry.json"
    $coverageSnapshot = Join-Path $SeedOutputDir "runtime_coverage_snapshot.json"
    $bridgeCli = Join-Path $ScriptRoot "fuzzer\hook_energy\seed_generation\zend_runtime\bridge_cli.py"

    python $bridgeCli `
        --operation prepare-registry `
        --registry $coverageSnapshot `
        --plugin-slug $PluginSlug `
        --callback-registry-output $registryPath
    if ($LASTEXITCODE -ne 0) {
        throw "Zend callback registry preparation failed."
    }

    $webContainerId = (& $ComposeArgs[0] $ComposeArgs[1..($ComposeArgs.Count - 1)] ps -q web).Trim()
    if (-not $webContainerId) {
        throw "Could not resolve the running web container for Zend registry copy."
    }
    docker exec $webContainerId sh -lc "mkdir -p /shared/opcode-events && chown www-data:www-data /shared/opcode-events"
    if ($LASTEXITCODE -ne 0) {
        throw "Could not prepare /shared/opcode-events."
    }
    docker cp $registryPath "${webContainerId}:/shared/hookphuzz-callback-registry.json"
    if ($LASTEXITCODE -ne 0) {
        throw "Could not copy Zend callback registry into web container."
    }
}

Push-Location $scriptRoot
$overridePath = $null
$legacyRunId = ""
if ($UseZendDiscovery) {
    $safePluginSlug = ($PluginSlug -replace "[^A-Za-z0-9._-]", "-").Trim("-")
    $legacyRunId = $safePluginSlug + "-" + (Get-Date -Format "yyyyMMddTHHmmssZ")
}
try {
    Write-Host "Using WordPress plugin: $PluginSlug"
    $overrideParameters = @{
        PluginSlug = $PluginSlug
        BootstrapConfigSlug = $BootstrapConfigSlug
        LegacyRunId = $legacyRunId
        UseZendDiscovery = $UseZendDiscovery
        StopOnVulnCount = $StopOnVulnCount
    }
    $overridePath = New-PluginOverrideFile @overrideParameters
    $composeArgs = Get-ComposeArgs -OverridePath $overridePath

    Write-Host "Checking Docker availability"
    Invoke-Compose -ComposeArgs $composeArgs -AdditionalArgs @("version")

    $requiredPlugin = Resolve-PhuzzPluginZip -ScriptRoot $scriptRoot -PluginZipDirectory $pluginZipDir -PluginSlug $PluginSlug
    if ($PluginSlug -eq "show-all-comments-in-one-page" -and ($ForcePlugins -or -not (Test-Path -LiteralPath $requiredPlugin -PathType Leaf))) {
        Write-Host "Ensuring default plugin ZIP exists"
        if ($ForcePlugins) {
            & $pluginScript -Force
        } else {
            & $pluginScript
        }
    } else {
        Write-Host "Using local plugin ZIP for $PluginSlug"
        if ($ForcePlugins) {
            Write-Host "-ForcePlugins only applies to the default download script; selected plugin must exist locally."
        }
    }

    $requiredConfig = Join-Path $scriptRoot ("fuzzer\configs\{0}.json" -f $BootstrapConfigSlug.Replace("/", [System.IO.Path]::DirectorySeparatorChar))
    $requiredWpCli = Join-Path $scriptRoot "web\applications\wordpress\wp-cli.phar"

    Assert-PathExists -Path $requiredConfig -Hint "Choose an existing bootstrap config slug."
    Assert-PathExists -Path $requiredPlugin -Hint "Add $PluginSlug.zip to PLUGIN_ZIP_DIR or web\applications\wordpress\_plugins."
    Write-Host "Plugin ZIP: $requiredPlugin"
    Assert-PathExists -Path $requiredWpCli -Hint "The WordPress bootstrap artifact is missing from this checkout."

    $overrideParameters["RequiredPlugins"] = @(Resolve-PhuzzRequiredPlugins `
        -ScriptRoot $scriptRoot `
        -PluginZipDirectory $pluginZipDir `
        -PluginZip $requiredPlugin `
        -DependsOn $DependsOn `
        -NoPrompt:$NoDependencyPrompt)

    . (Join-Path $scriptDir "invoke-online-linked.ps1")
    # Static primary starts from the PHUZZ old configs and keeps their params: nothing to compare.
    $comparePrompt = [bool]$runtimeSettings["OnlineComparePrompt"] -and -not $NoComparePrompt -and $OnlineStaticPrimary -ne 1
    $phuzzOldConfigsDir = ""
    # Static primary needs the static configs even though it never asks to compare.
    if ($comparePrompt -or $OnlineStaticPrimary -eq 1) {
        $phuzzOldConfigsDir = Join-Path $scriptRoot ("fuzzer\output\static-configs\{0}" -f $legacyRunId)
        New-PhuzzOldConfigs -ScriptRoot $scriptRoot -PluginZip $requiredPlugin -OutputDir $phuzzOldConfigsDir
    }
    # Static primary starts on an empty database and tmpfs (no backup); a normal run keeps the database.
    $environmentReset = Reset-PhuzzStaticPrimaryEnvironment -StaticPrimary $OnlineStaticPrimary -ComposeArgs $composeArgs

    Start-WordPressWithTheme `
        -ScriptRoot $scriptRoot `
        -PluginSlug $PluginSlug `
        -Theme $Theme `
        -NoPrompt:$NoDependencyPrompt `
        -ComposeArgs $composeArgs `
        -OverrideParameters $overrideParameters `
        -TimeoutSeconds $WebTimeoutSeconds

    if ($UseZendDiscovery) {
        Reset-ZendRuntimeArtifacts -ComposeArgs $composeArgs
    }

    Write-Host "Starting fuzzer container"
    Invoke-Compose -ComposeArgs $composeArgs -AdditionalArgs @("up", "-d", $fuzzerService, "--build")

    $phase1OutputDir = Join-Path $scriptRoot ("fuzzer\output\online-seed-generation\{0}" -f $legacyRunId)
    $agtReportPath = Join-Path $phase1OutputDir "agt-report.json"
    if ($UseZendDiscovery) {
        Invoke-PhuzzGatewayBootstrap -AgtAllGateways $OnlineAgtAllGateways -ScriptRoot $scriptRoot `
            -AgtReportPath $agtReportPath -ComposeArgs $composeArgs
    }

    $onlineSeedOutputDir = Join-Path $scriptRoot ("fuzzer\output\online-seed-generation\{0}" -f $legacyRunId)
    New-Item -ItemType Directory -Path $onlineSeedOutputDir -Force | Out-Null
    Export-LiveSeedSuggestions -ScriptRoot $scriptRoot -WaitSeconds $SeedWaitSeconds -ComposeArgs $composeArgs -OutputDir $onlineSeedOutputDir
    Initialize-ZendCallbackRegistry `
        -ScriptRoot $scriptRoot `
        -PluginSlug $PluginSlug `
        -SeedOutputDir $onlineSeedOutputDir `
        -LegacyRunId $legacyRunId `
        -ComposeArgs $composeArgs
    # Static primary brings its own report; off, the campaign gets today's arguments.
    $runConditionsPath = Join-Path $phase1OutputDir "run_conditions.json"
    if ($OnlineStaticPrimary -eq 1) {
        Write-PhuzzRunConditions -Path $runConditionsPath -ScriptRoot $scriptRoot -PluginZip $requiredPlugin `
            -EnvironmentReset $environmentReset -AgtAllGateways $OnlineAgtAllGateways `
            -StaticPrimary $OnlineStaticPrimary -ComposeArgs $composeArgs
    }
    $staticPrimaryParameters = Get-StaticPrimaryOnlineLinkedParameters -StaticPrimary $OnlineStaticPrimary `
        -AgtAllGateways $OnlineAgtAllGateways -StaticConfigsDir $phuzzOldConfigsDir -PluginZip $requiredPlugin `
        -RunConditionsPath $runConditionsPath -AgtReportPath $agtReportPath
    Invoke-OnlineLinked `
        -ScriptRoot $scriptRoot `
        -PluginSlug $PluginSlug `
        -LegacyRunId $legacyRunId `
        -SuggestedSeedsPath (Join-Path $onlineSeedOutputDir "suggested_seeds.json") `
        -BootstrapConfig $requiredConfig `
        -CallbackRegistry (Join-Path (Join-Path (Join-Path $onlineSeedOutputDir "zend-bridge") $legacyRunId) "hookphuzz-callback-registry.json") `
        -Service $fuzzerService `
        -OnlineTimeoutSeconds $OnlineTimeoutSeconds `
        -OnlineMaxVersions $OnlineMaxVersions `
        -OnlineMaxCandidates $OnlineMaxCandidates `
        -OnlineCampaignTimeoutSeconds $OnlineCampaignTimeoutSeconds `
        -OnlineParallel $OnlineParallel `
        -OnlineParallelNodes $OnlineParallelNodes `
        -OnlineParallelSeconds $OnlineParallelSeconds `
        -OnlineKeepRuntimeArtifacts $OnlineKeepRuntimeArtifacts `
        -OnlineStaticParamsZip $(if ($OnlineStaticParams -eq 1) { $requiredPlugin } else { "" }) `
        -OnlineComparePrompt $comparePrompt `
        -OnlineCompareReferencesDir $runtimeSettings["OnlineCompareReferencesDir"] `
        -PhuzzOldConfigsDir $phuzzOldConfigsDir `
        @staticPrimaryParameters `
        -OverridePath $overridePath `
        -ComposeArgs $composeArgs
} finally {
    if ($overridePath -and (Test-Path -LiteralPath $overridePath)) {
        Remove-Item -LiteralPath $overridePath -Force
    }
    Pop-Location
}
