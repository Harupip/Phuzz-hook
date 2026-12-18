function Read-PhuzzEnv {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Missing PHUZZ settings file: $Path"
    }

    $settings = @{}
    $lineNumber = 0
    foreach ($line in Get-Content -LiteralPath $Path) {
        $lineNumber++
        $trimmed = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed.StartsWith("#")) {
            continue
        }
        if ($trimmed -notmatch '^(?<key>[A-Za-z_][A-Za-z0-9_]*)=(?<value>.*)$') {
            throw "Invalid PHUZZ setting at ${Path}:$lineNumber. Expected KEY=VALUE."
        }

        $settings[$matches["key"]] = $matches["value"].Trim().Trim('"').Trim("'")
    }

    return $settings
}

function Get-PhuzzIntSetting {
    param(
        [Parameter(Mandatory)]
        [hashtable]$Settings,
        [Parameter(Mandatory)]
        [hashtable]$BoundParameters,
        [Parameter(Mandatory)]
        [string]$ParameterName,
        [Parameter(Mandatory)]
        [string]$Key,
        [Parameter(Mandatory)]
        [int]$Default,
        [Parameter(Mandatory)]
        [int]$Minimum,
        [Parameter(Mandatory)]
        [int]$Maximum
    )

    if ($BoundParameters.ContainsKey($ParameterName)) {
        $value = [int]$BoundParameters[$ParameterName]
    } elseif ($Settings.ContainsKey($Key)) {
        $rawValue = [string]$Settings[$Key]
        $parsedValue = 0
        if (-not [int]::TryParse($rawValue, [ref]$parsedValue)) {
            throw "Invalid PHUZZ setting '$Key' value '$rawValue'. Expected an integer."
        }
        $value = $parsedValue
    } else {
        $value = $Default
    }

    if ($value -lt $Minimum -or $value -gt $Maximum) {
        throw "PHUZZ setting '$Key' must be between $Minimum and $Maximum."
    }

    return $value
}

function Resolve-PhuzzRuntimeSettings {
    param(
        [Parameter(Mandatory)]
        [string]$Path,
        [Parameter(Mandatory)]
        [hashtable]$BoundParameters
    )

    $settings = Read-PhuzzEnv -Path $Path
    $pluginZipDirectory = [string]$settings["PLUGIN_ZIP_DIR"]
    if (-not [string]::IsNullOrWhiteSpace($pluginZipDirectory)) {
        if (-not [System.IO.Path]::IsPathRooted($pluginZipDirectory)) {
            $pluginZipDirectory = Join-Path (Split-Path -Parent $Path) $pluginZipDirectory
        }
        $pluginZipDirectory = [System.IO.Path]::GetFullPath($pluginZipDirectory)
    }
    # PHUZZ old (experiment) config root for comparison prompt mode 2; empty keeps the Python default.
    $compareReferencesDirectory = [string]$settings["ONLINE_COMPARE_REFERENCES_DIR"]
    if (-not [string]::IsNullOrWhiteSpace($compareReferencesDirectory)) {
        if (-not [System.IO.Path]::IsPathRooted($compareReferencesDirectory)) {
            $compareReferencesDirectory = Join-Path (Split-Path -Parent $Path) $compareReferencesDirectory
        }
        $compareReferencesDirectory = [System.IO.Path]::GetFullPath($compareReferencesDirectory)
    }
    $staticPrimary = Get-PhuzzIntSetting -Settings $settings -BoundParameters $BoundParameters -ParameterName "OnlineStaticPrimary" -Key "ONLINE_STATIC_PRIMARY" -Default 0 -Minimum 0 -Maximum 1
    $staticParams = Get-PhuzzIntSetting -Settings $settings -BoundParameters $BoundParameters -ParameterName "OnlineStaticParams" -Key "ONLINE_STATIC_PARAMS" -Default 0 -Minimum 0 -Maximum 1
    # The schema-2 report of static primary builds on the static-params scan.
    if ($staticPrimary -eq 1) {
        $staticParams = 1
    }
    return [ordered]@{
        PluginZipDirectory = $pluginZipDirectory
        OnlineCompareReferencesDir = $compareReferencesDirectory
        OnlineComparePrompt = Get-PhuzzIntSetting -Settings $settings -BoundParameters $BoundParameters -ParameterName "OnlineComparePrompt" -Key "ONLINE_COMPARE_PROMPT" -Default 0 -Minimum 0 -Maximum 1
        OnlineTimeoutSeconds = Get-PhuzzIntSetting -Settings $settings -BoundParameters $BoundParameters -ParameterName "OnlineTimeoutSeconds" -Key "ONLINE_TIMEOUT_SECONDS" -Default 120 -Minimum 1 -Maximum 120
        OnlineMaxVersions = Get-PhuzzIntSetting -Settings $settings -BoundParameters $BoundParameters -ParameterName "OnlineMaxVersions" -Key "ONLINE_MAX_VERSIONS" -Default 2 -Minimum 1 -Maximum 20
        OnlineMaxCandidates = Get-PhuzzIntSetting -Settings $settings -BoundParameters $BoundParameters -ParameterName "OnlineMaxCandidates" -Key "ONLINE_MAX_CANDIDATES" -Default 32 -Minimum 1 -Maximum 128
        OnlineCampaignTimeoutSeconds = Get-PhuzzIntSetting -Settings $settings -BoundParameters $BoundParameters -ParameterName "OnlineCampaignTimeoutSeconds" -Key "ONLINE_CAMPAIGN_TIMEOUT_SECONDS" -Default 3600 -Minimum 1 -Maximum 86400
        OnlineParallel = Get-PhuzzIntSetting -Settings $settings -BoundParameters $BoundParameters -ParameterName "OnlineParallel" -Key "ONLINE_PARALLEL" -Default 0 -Minimum 0 -Maximum 1
        OnlineParallelNodes = Get-PhuzzIntSetting -Settings $settings -BoundParameters $BoundParameters -ParameterName "OnlineParallelNodes" -Key "ONLINE_PARALLEL_NODES" -Default 10 -Minimum 2 -Maximum 50
        OnlineParallelSeconds = Get-PhuzzIntSetting -Settings $settings -BoundParameters $BoundParameters -ParameterName "OnlineParallelSeconds" -Key "ONLINE_PARALLEL_SECONDS" -Default 240 -Minimum 1 -Maximum 86400
        OnlineKeepRuntimeArtifacts = Get-PhuzzIntSetting -Settings $settings -BoundParameters $BoundParameters -ParameterName "OnlineKeepRuntimeArtifacts" -Key "ONLINE_KEEP_RUNTIME_ARTIFACTS" -Default 0 -Minimum 0 -Maximum 1
        OnlineStaticParams = $staticParams
        OnlineAgtAllGateways = Get-PhuzzIntSetting -Settings $settings -BoundParameters $BoundParameters -ParameterName "OnlineAgtAllGateways" -Key "ONLINE_AGT_ALL_GATEWAYS" -Default 0 -Minimum 0 -Maximum 1
        OnlineStaticPrimary = $staticPrimary
        OnlineExperiment = Get-PhuzzIntSetting -Settings $settings -BoundParameters $BoundParameters -ParameterName "OnlineExperiment" -Key "ONLINE_EXPERIMENT" -Default 0 -Minimum 0 -Maximum 1
        StopOnVulnCount = Get-PhuzzIntSetting -Settings $settings -BoundParameters $BoundParameters -ParameterName "StopOnVulnCount" -Key "HOOKPHUZZ_STOP_ON_VULN" -Default 0 -Minimum 0 -Maximum 100000
    }
}

function Resolve-PhuzzPluginZip {
    param(
        [string]$ScriptRoot,
        [string]$PluginZipDirectory,
        [string]$PluginSlug
    )

    if ($PluginZipDirectory) {
        $preferred = Join-Path $PluginZipDirectory "$PluginSlug.zip"
        if (Test-Path -LiteralPath $preferred -PathType Leaf) {
            return $preferred
        }
    }
    return Join-Path $ScriptRoot "web\applications\wordpress\_plugins\$PluginSlug.zip"
}
