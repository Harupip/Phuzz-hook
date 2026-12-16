# Plugins that the target plugin needs, for example Elementor for its add-ons. Load wordpress-theme.ps1 first.
# They are read from the target ZIP before Docker starts: such a plugin activates without an error but registers fewer hooks.

function Read-PhuzzPluginZip {
    param([string]$Path)

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [System.IO.Compression.ZipFile]::OpenRead($Path)
    try {
        foreach ($entry in $archive.Entries | Where-Object { $_.FullName -match '^[^/\\]+[/\\][^/\\]+\.php$' }) {
            $reader = [System.IO.StreamReader]::new($entry.Open())
            try { $code = $reader.ReadToEnd() } finally { $reader.Dispose() }
            $header = $code.Substring(0, [Math]::Min(8192, $code.Length))
            if ($header -notmatch '(?im)^[ \t/*#@]*Plugin Name:') {
                continue
            }
            $fields = @{}
            foreach ($name in "Version", "Requires at least", "Requires Plugins", "Elementor tested up to") {
                $fields[$name] = if ($header -match "(?im)^[ \t/*#@]*$($name):[ \t]*(.+?)\s*$") { $matches[1] } else { "" }
            }
            return [pscustomobject]@{
                Slug = ($entry.FullName -split '[/\\]')[0]
                Version = $fields["Version"]
                Requires = if ($fields["Requires at least"] -match '^\d+(?:\.\d+)+') { $matches[0] } else { "" }
                RequiresPlugins = $fields["Requires Plugins"]
                ElementorTested = if ($fields["Elementor tested up to"] -match '^\d+(?:\.\d+)+') { $matches[0] } else { "" }
                InstallLinks = @([regex]::Matches($code, 'action=install-plugin&(?:amp;)?plugin=([a-z0-9-]+)') | ForEach-Object { $_.Groups[1].Value })
            }
        }
        throw "no <plugin>/*.php with a Plugin Name header inside"
    } finally {
        $archive.Dispose()
    }
}

function Find-PhuzzRequiredPlugins {
    # Checks such as class_exists('WooCommerce') are left out on purpose: they are mostly optional integrations.
    param($Plugin)

    $slugs = @($Plugin.RequiresPlugins -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[a-z0-9-]+$' })
    if ($Plugin.ElementorTested) {
        $slugs += "elementor"
    }
    $slugs += $Plugin.InstallLinks
    foreach ($slug in $slugs | Select-Object -Unique | Where-Object { $_ -ne $Plugin.Slug }) {
        [pscustomobject]@{ Slug = $slug; Version = if ($slug -eq "elementor") { $Plugin.ElementorTested } else { "" }; Exact = $false }
    }
}

function Get-PhuzzRequiredPluginZips {
    param([string]$ScriptRoot, [string]$PluginZipDirectory, [string]$Slug)

    $wordpress = Join-Path $ScriptRoot "web\applications\wordpress"
    $folders = @(
        @{ Local = $PluginZipDirectory; Container = "/plugin-zips" }
        @{ Local = Join-Path $wordpress "_plugins"; Container = "./_plugins" }
        @{ Local = Join-Path $wordpress "_plugins\required"; Container = "./_plugins/required" }
    )
    $wordpressVersion = Get-PhuzzWordPressVersion -WordPressDirectory $wordpress
    $seen = @()
    foreach ($folder in $folders) {
        if (-not $folder.Local -or -not (Test-Path -LiteralPath $folder.Local -PathType Container)) {
            continue
        }
        # The path ends up inside double quotes in install.sh.
        $files = Get-ChildItem -LiteralPath $folder.Local -Filter "$Slug*.zip" -File |
            Where-Object { $_.Name -match "^$Slug[^a-z0-9_-]" -and $_.Name -notmatch '[$`]' } | Sort-Object Name
        foreach ($file in $files) {
            # PLUGIN_ZIP_DIR may be one of the other two folders.
            if ($file.FullName -in $seen) {
                continue
            }
            $seen += $file.FullName
            try {
                $plugin = Read-PhuzzPluginZip -Path $file.FullName
            } catch {
                Write-Host "Skipping plugin ZIP $($file.Name): $($_.Exception.Message)" -ForegroundColor Yellow
                continue
            }
            if ($plugin.Slug -ne $Slug) {
                Write-Host "Skipping plugin ZIP $($file.Name): it contains '$($plugin.Slug)'" -ForegroundColor Yellow
                continue
            }
            if ($plugin.Requires -and [version]$plugin.Requires -gt $wordpressVersion) {
                Write-Host "Skipping plugin ZIP $($file.Name): it needs WordPress $($plugin.Requires) or newer, this checkout runs $wordpressVersion" -ForegroundColor Yellow
                continue
            }
            [pscustomobject]@{ Slug = $Slug; Version = $plugin.Version; Name = $file.BaseName; Path = "$($folder.Container)/$($file.Name)" }
        }
    }
}

function New-PhuzzRequiredPluginError {
    # phuzz.ps1 -AllPlugins collects these by the data key to print the list at the end of a batch.
    param([string]$Message, [string]$Slug)

    $exception = [System.Exception]::new($Message)
    $exception.Data["PhuzzRequiredPlugin"] = $Slug
    return $exception
}

function Save-PhuzzRequiredPluginDownload {
    # Kept apart from _plugins, where -AllPlugins and the menu take every ZIP as a plugin to fuzz.
    param([string]$ScriptRoot, [string]$Slug, [string]$Name)

    $wordpress = Join-Path $ScriptRoot "web\applications\wordpress"
    $directory = Join-Path $wordpress "_plugins\required"
    $url = "https://downloads.wordpress.org/plugin/$Name.zip"
    $partial = Join-Path $directory "$Name.zip.partial"
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
    Write-Host "Downloading $url"
    try {
        Invoke-WebRequest -Uri $url -OutFile $partial -UseBasicParsing
        $plugin = Read-PhuzzPluginZip -Path $partial
        $wordpressVersion = Get-PhuzzWordPressVersion -WordPressDirectory $wordpress
        if ($plugin.Requires -and [version]$plugin.Requires -gt $wordpressVersion) {
            throw "version $($plugin.Version) needs WordPress $($plugin.Requires) or newer, this checkout runs $wordpressVersion."
        }
        Move-Item -LiteralPath $partial -Destination (Join-Path $directory "$Name.zip") -Force
    } catch {
        throw (New-PhuzzRequiredPluginError -Slug $Slug -Message "Could not use $url : $($_.Exception.Message) Choose another version with -DependsOn $Slug.<version> (list: https://wordpress.org/plugins/$Slug/advanced/), or put its ZIP in $directory.")
    } finally {
        if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial -Force }
    }
    return [pscustomobject]@{ Slug = $Slug; Path = "./_plugins/required/$Name.zip" }
}

function Resolve-PhuzzRequiredPlugins {
    # Returns @{ Slug; Path } per plugin to install before the target. Path is the one inside the web container.
    param(
        [string]$ScriptRoot,
        [string]$PluginZipDirectory,
        [string]$PluginZip,
        [AllowEmptyString()][string]$DependsOn,
        [switch]$NoPrompt
    )

    $names = @($DependsOn -split ',' | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })
    if ($names.Count -eq 1 -and $names[0] -eq "none") {
        return
    }
    if ($names.Count -gt 0) {
        $required = foreach ($name in $names) {
            if ($name -notmatch '^(?<slug>[a-z0-9_-]+)(?:\.(?<version>\d[a-z0-9_.-]*))?$') {
                throw "Invalid -DependsOn value '$name'. Use <slug>, <slug>.<version> or none."
            }
            [pscustomobject]@{ Slug = $matches["slug"]; Version = [string]$matches["version"]; Exact = [bool]$matches["version"] }
        }
    } else {
        try {
            $required = Find-PhuzzRequiredPlugins -Plugin (Read-PhuzzPluginZip -Path $PluginZip)
        } catch {
            Write-Host "Could not check which plugins $(Split-Path -Leaf $PluginZip) needs: $($_.Exception.Message)" -ForegroundColor Yellow
            return
        }
    }

    foreach ($item in $required) {
        $slug = $item.Slug
        $name = if ($item.Version) { "$slug.$($item.Version)" } else { $slug }
        $zips = @(Get-PhuzzRequiredPluginZips -ScriptRoot $ScriptRoot -PluginZipDirectory $PluginZipDirectory -Slug $slug)
        $found = @($zips | Where-Object { $item.Version -and ($_.Version -eq $item.Version -or $_.Name -eq $name) } | Select-Object -First 1)
        if ($found.Count -eq 0 -and -not $item.Exact) {
            $found = @($zips | Where-Object { $_.Name -eq $slug } | Select-Object -First 1)
            if ($found.Count -eq 0) { $found = $zips }
        }
        if ($found.Count -eq 1) {
            Write-Host "Required plugin: $slug $($found[0].Version) ($($found[0].Path))"
            [pscustomobject]@{ Slug = $slug; Path = $found[0].Path }
            continue
        }

        Write-Host "This plugin needs plugin: $slug" -ForegroundColor Yellow
        $choice = -1
        if (-not $NoPrompt) {
            if ($found.Count -gt 1) {
                Write-Host "Several ZIPs contain it:"
                $options = @($found | ForEach-Object { "$slug $($_.Version) ($($_.Path))" })
            } else {
                $options = @("Download $name from wordpress.org")
            }
            $choice = Read-PhuzzChoice -Options ($options + "Run without $slug (hooks that depend on it will be missing)")
        }
        if ($choice -lt 0) {
            $problem = if ($found.Count -gt 1) { "several ZIPs of plugin '$slug' match" } else { "plugin '$name' is needed and has no usable ZIP" }
            throw (New-PhuzzRequiredPluginError -Slug $slug -Message "Stopped: $problem. Put $name.zip in $(Join-Path $ScriptRoot 'web\applications\wordpress\_plugins\required'), choose a version with -DependsOn $slug.<version>, or run without it with -DependsOn none.")
        }
        if ($choice -eq $options.Count) {
            Write-Host "Running without $slug; hooks that depend on it will be missing." -ForegroundColor Yellow
        } elseif ($found.Count -gt 1) {
            [pscustomobject]@{ Slug = $slug; Path = $found[$choice].Path }
        } else {
            Save-PhuzzRequiredPluginDownload -ScriptRoot $ScriptRoot -Slug $slug -Name $name
        }
    }
}
