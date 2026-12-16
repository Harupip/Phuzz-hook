# Theme selection for plugins that only run with a specific theme.
# A theme is @{ Slug; Zip }: Zip is a file name in _themes, or "" for a theme bundled with WordPress.

function Get-PhuzzThemeDirectory {
    param([string]$ScriptRoot)

    return Join-Path $ScriptRoot "web\applications\wordpress\_themes"
}

function ConvertTo-PhuzzThemeSlug {
    param([string]$Name)

    return ($Name.ToLowerInvariant() -replace "[^a-z0-9_-]+", "-").Trim("-")
}

function Get-PhuzzWordPressVersion {
    param([string]$WordPressDirectory)

    if ((Get-Content -Raw -LiteralPath (Join-Path $WordPressDirectory "wp-includes\version.php")) -notmatch "wp_version\s*=\s*'(\d+(?:\.\d+)+)") {
        throw "Could not read the WordPress version in $WordPressDirectory"
    }
    return [version]$matches[1]
}

function Read-PhuzzThemeZip {
    param([string]$Path)

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [System.IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $entry = $archive.Entries | Where-Object { $_.FullName -match '^[^/\\]+[/\\]style\.css$' } | Select-Object -First 1
        if (-not $entry) {
            throw "no <theme>/style.css inside"
        }
        $reader = [System.IO.StreamReader]::new($entry.Open())
        try { $style = $reader.ReadToEnd() } finally { $reader.Dispose() }
        return [pscustomobject]@{
            Slug = ($entry.FullName -split '[/\\]')[0]
            Zip = Split-Path -Leaf $Path
            Name = if ($style -match '(?im)^[ \t/*#@]*Theme Name:[ \t]*(.+?)\s*$') { $matches[1] } else { "" }
            Requires = if ($style -match '(?im)^[ \t/*#@]*Requires at least:[ \t]*(\d+(?:\.\d+)+)') { $matches[1] } else { "" }
        }
    } finally {
        $archive.Dispose()
    }
}

function Get-PhuzzThemeZips {
    param([string]$ScriptRoot)

    $directory = Get-PhuzzThemeDirectory -ScriptRoot $ScriptRoot
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
        return
    }
    foreach ($file in Get-ChildItem -LiteralPath $directory -Filter "*.zip" -File | Sort-Object Name) {
        # The name ends up inside double quotes in install.sh.
        if ($file.Name -match '[$`]') {
            Write-Host "Skipping theme ZIP $($file.Name): rename it without `$ or backtick." -ForegroundColor Yellow
            continue
        }
        try {
            Read-PhuzzThemeZip -Path $file.FullName
        } catch {
            Write-Host "Skipping theme ZIP $($file.Name): $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
}

function Find-PhuzzRequiredTheme {
    # WordPress has no "requires theme" header, so the name comes from the message the plugin prints.
    param([AllowEmptyString()][string]$Text)

    $plain = [System.Net.WebUtility]::HtmlDecode(($Text -replace '<[^>]*>', ''))
    if ($plain -match 'theme directory "(?<name>[^"]+)" does not exist') {
        return [pscustomobject]@{ Needed = $true; Slug = $matches["name"] }
    }
    $plain = $plain -replace '["\u2018\u2019\u201C\u201D]', ''

    $notNames = "a", "an", "the", "your", "this", "that", "any", "active", "current", "compatible", "supported", "different",
        "another", "parent", "child", "block", "classic", "default", "valid", "wordpress", "for", "to", "and", "or", "of", "with", "in", "on", "by"
    $patterns = @(
        '(?i)\b(?:requires?|needs?|install|activate|switch to)\s+(?:and\s+activate\s+)?(?:(?:the|an?|your)\s+)?(?<name>[\w''-]+(?:\s+[\w''-]+){0,2}?)\s+theme\b'
        '\b(?:(?:The|This|Your|Please)\s+)?(?<name>[A-Z][\w''-]*(?:\s+[A-Z][\w''-]*){0,3})\s+[Tt]heme\s[^.\n]{0,40}\b(?:required|installed|active|activated|enabled|missing|found)\b'
    )
    foreach ($pattern in $patterns) {
        foreach ($match in [regex]::Matches($plain, $pattern)) {
            $words = $match.Groups["name"].Value -split '\s+'
            if (-not ($words | Where-Object { $_ -in $notNames })) {
                return [pscustomobject]@{ Needed = $true; Slug = ConvertTo-PhuzzThemeSlug -Name ($words -join " ") }
            }
        }
    }

    $needed = $plain -match '(?i)\btheme\b[^.\n]{0,40}\b(?:required|not (?:installed|active|activated|supported|found)|must be|needs to be|to be installed|missing)\b' -or
        $plain -match '(?i)\b(?:requires?|needs?)\b[^.\n]{0,40}\btheme\b'
    return [pscustomobject]@{ Needed = $needed; Slug = "" }
}

function Find-PhuzzMentionedTheme {
    param([AllowEmptyString()][string]$Text)

    if ($Text -match 'switch_theme\(\s*[''"](?<slug>[\w-]+)[''"]') {
        return $matches["slug"]
    }
    return ""
}

function New-PhuzzThemeError {
    # phuzz.ps1 -AllPlugins collects these by the data key to print the list at the end of a batch.
    param([string]$Message, [string]$Slug)

    $exception = [System.Exception]::new($Message)
    $exception.Data["PhuzzTheme"] = $Slug
    return $exception
}

function Test-PhuzzCanAsk {
    # Piped input is not an answer: it could pick a download nobody asked for.
    return -not [Console]::IsInputRedirected
}

function Read-PhuzzChoice {
    # Returns the chosen 0-based index, or -1 for "Stop" and for runs that cannot ask.
    param([string[]]$Options)

    for ($index = 0; $index -lt $Options.Count; $index++) {
        Write-Host ("  {0}) {1}" -f ($index + 1), $Options[$index])
    }
    $stop = $Options.Count + 1
    Write-Host "  $stop) Stop"
    if (-not (Test-PhuzzCanAsk)) {
        return -1
    }
    while ($true) {
        try {
            $choice = [string](Read-Host "Select [1-$stop]")
        } catch {
            return -1
        }
        $selected = 0
        if ([int]::TryParse($choice.Trim(), [ref]$selected) -and $selected -ge 1 -and $selected -le $stop) {
            return $(if ($selected -eq $stop) { -1 } else { $selected - 1 })
        }
        Write-Host "Choose a number from 1 to $stop."
    }
}

function Save-PhuzzThemeDownload {
    param([string]$ScriptRoot, [string]$Slug)

    $directory = Get-PhuzzThemeDirectory -ScriptRoot $ScriptRoot
    $url = "https://downloads.wordpress.org/theme/$Slug.zip"
    $partial = Join-Path $directory "$Slug.zip.partial"
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
    Write-Host "Downloading $url"
    try {
        Invoke-WebRequest -Uri $url -OutFile $partial -UseBasicParsing
        $null = Read-PhuzzThemeZip -Path $partial
        Move-Item -LiteralPath $partial -Destination (Join-Path $directory "$Slug.zip")
    } catch {
        throw (New-PhuzzThemeError -Slug $Slug -Message "Could not download theme '$Slug' from wordpress.org: $($_.Exception.Message) If it is a paid theme, put its ZIP in $directory and run again.")
    } finally {
        if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial -Force }
    }
    return Read-PhuzzThemeZip -Path (Join-Path $directory "$Slug.zip")
}

function Resolve-PhuzzTheme {
    # Finds the theme locally; asks only when there is a real choice to make. Never downloads without a yes.
    param(
        [string]$ScriptRoot,
        [AllowEmptyString()][string]$Slug,
        [string]$Reason,
        [switch]$NoPrompt
    )

    $directory = Get-PhuzzThemeDirectory -ScriptRoot $ScriptRoot
    $wordpress = Split-Path -Parent $directory
    $zips = @(Get-PhuzzThemeZips -ScriptRoot $ScriptRoot)
    if ($Slug) {
        $found = @($zips | Where-Object { [System.IO.Path]::GetFileNameWithoutExtension($_.Zip) -eq $Slug -and $_.Slug -ne $Slug })
        if ($found.Count -eq 0) {
            $found = @($zips | Where-Object { $_.Slug -eq $Slug })
        }
        if ($found.Count -eq 0) {
            $found = @($zips | Where-Object { (ConvertTo-PhuzzThemeSlug -Name $_.Name) -eq $Slug })
        }
        if ($found.Count -eq 0 -and (Test-Path -LiteralPath (Join-Path $wordpress "wp-content\themes\$Slug\style.css") -PathType Leaf)) {
            return [pscustomobject]@{ Slug = $Slug.ToLowerInvariant(); Zip = "" }
        }
    } else {
        $found = $zips
    }

    $theme = $null
    if ($Slug -and $found.Count -eq 1) {
        $theme = $found[0]
        Write-Host "Found theme ZIP: $($theme.Zip)"
    } elseif (-not $NoPrompt -and $found.Count -gt 0) {
        Write-Host $(if ($Slug) { "Several ZIPs contain theme '$Slug':" } else { "Choose the theme to run with:" })
        $choice = Read-PhuzzChoice -Options @($found | ForEach-Object { "$($_.Slug) ($($_.Zip))" })
        if ($choice -ge 0) { $theme = $found[$choice] }
    } elseif (-not $NoPrompt -and $Slug -match '^[a-z0-9_-]+$') {
        Write-Host "No ZIP for theme '$Slug' in $directory"
        if ((Read-PhuzzChoice -Options @("Download $Slug from wordpress.org")) -eq 0) {
            $theme = Save-PhuzzThemeDownload -ScriptRoot $ScriptRoot -Slug $Slug.ToLowerInvariant()
        }
    }
    if (-not $theme) {
        $label = if ($Slug) { "theme '$Slug'" } else { "a theme (name not recognised)" }
        throw (New-PhuzzThemeError -Slug $Slug -Message "Stopped: $label is needed. Put its ZIP in $directory and run again, or pass -Theme <slug or ZIP name>. Original message: $Reason")
    }

    if ($theme.Requires) {
        $wordpressVersion = Get-PhuzzWordPressVersion -WordPressDirectory $wordpress
        if ([version]$theme.Requires -gt $wordpressVersion) {
            throw (New-PhuzzThemeError -Slug $theme.Slug -Message "Theme ZIP $($theme.Zip) needs WordPress $($theme.Requires) or newer, this checkout runs $wordpressVersion. Put an older version of the theme in $directory instead.")
        }
    }
    return [pscustomobject]@{ Slug = $theme.Slug; Zip = $theme.Zip }
}

function Read-PhuzzPluginThemes {
    param([string]$ScriptRoot)

    $path = Join-Path (Get-PhuzzThemeDirectory -ScriptRoot $ScriptRoot) "plugin-themes.json"
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        return @{}
    }
    # Windows PowerShell has no ConvertFrom-Json -AsHashtable.
    $themes = @{}
    foreach ($property in (Get-Content -Raw -LiteralPath $path | ConvertFrom-Json).PSObject.Properties) {
        $themes[$property.Name] = $property.Value
    }
    return $themes
}

function Get-PhuzzPluginTheme {
    param([string]$ScriptRoot, [string]$PluginSlug)

    $saved = (Read-PhuzzPluginThemes -ScriptRoot $ScriptRoot)[$PluginSlug]
    if (-not $saved) {
        return $null
    }
    if ($saved.Zip -and -not (Test-Path -LiteralPath (Join-Path (Get-PhuzzThemeDirectory -ScriptRoot $ScriptRoot) $saved.Zip) -PathType Leaf)) {
        Write-Host "Remembered theme ZIP $($saved.Zip) is gone; starting $PluginSlug with the default theme." -ForegroundColor Yellow
        return $null
    }
    return [pscustomobject]@{ Slug = $saved.Slug; Zip = $saved.Zip }
}

function Save-PhuzzPluginTheme {
    param([string]$ScriptRoot, [string]$PluginSlug, $Theme)

    $directory = Get-PhuzzThemeDirectory -ScriptRoot $ScriptRoot
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
    $themes = Read-PhuzzPluginThemes -ScriptRoot $ScriptRoot
    $themes[$PluginSlug] = [ordered]@{ Slug = $Theme.Slug; Zip = $Theme.Zip }
    $themes | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $directory "plugin-themes.json") -Encoding utf8
}

function Get-PhuzzPluginStartState {
    # Activating again is harmless when the plugin is active, and repeats the original error when it is not.
    param([string[]]$ComposeArgs, [string]$PluginSlug, [string[]]$RequiredPlugins = @())

    $command = @'
cd /var/www/html
export HOME=/tmp FUZZER_SETUP=1
wp() { ./wp-cli.phar "$@"; }
theme=$(wp option get stylesheet --skip-plugins --skip-themes 2>/dev/null | tail -n 1)
[ -d "wp-content/themes/$theme" ] || echo "The theme directory \"$theme\" does not exist."
wp plugin activate "$1" 2>&1 | grep -vE '(Deprecated|Notice):|Zend OPcache|^hookphuzz_opcode:' | tail -n 20
echo "@@mentions"
grep -rhoE --include='*.php' "switch_theme\( *['\"][A-Za-z0-9_-]+['\"]" "wp-content/plugins/$1" 2>/dev/null | sort -u | head -n 5
echo "@@theme $theme"
wp plugin is-active "$1" 2>/dev/null && echo "@@active"
shift
for required in "$@"; do wp plugin is-active "$required" 2>/dev/null || echo "@@inactive $required"; done
exit 0
'@.Replace("`r`n", "`n")
    # Windows PowerShell drops the double quotes of an argument and stops on redirected stderr.
    $ErrorActionPreference = "Continue"
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($command))
    $output = @(& $ComposeArgs[0] $ComposeArgs[1..($ComposeArgs.Count - 1)] exec -T -u www-data web bash -c "source <(echo $encoded | base64 -d)" phuzz-theme $PluginSlug @RequiredPlugins 2>&1 | ForEach-Object { "$_" })
    if ($LASTEXITCODE -ne 0) {
        throw "Could not check plugin $PluginSlug in the web container: $($output -join ' ')"
    }
    $text = $output -join "`n"
    $parts = $text -split "@@mentions", 2
    return [pscustomobject]@{
        Active = $text -match '(?m)^@@active\s*$'
        Theme = if ($text -match '(?m)^@@theme (\S+)') { $matches[1] } else { "" }
        Message = $parts[0].Trim()
        InactiveRequired = @([regex]::Matches($text, '(?m)^@@inactive (\S+)') | ForEach-Object { $_.Groups[1].Value })
        Mentions = ($parts[1] -replace '(?m)^@@.*$', '').Trim()
    }
}
