# Standalone, read-only database backup. Dot-source this file before calling the functions.
$script:PhuzzBackupRepositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..\..'))
$script:PhuzzBackupSource = Join-Path $PSScriptRoot 'wordpress-database-backup-source.py'

function Get-PhuzzDatabaseIdentity {
    param([string[]]$ComposeArgs)
    $json = & python $script:PhuzzBackupSource identity @ComposeArgs
    if ($LASTEXITCODE -ne 0) { throw 'Could not determine database identity.' }
    return ($json | ConvertFrom-Json)
}

function Invoke-PhuzzDatabaseDump {
    param([string]$Path, [string[]]$ComposeArgs)
    & python $script:PhuzzBackupSource dump $Path @ComposeArgs
    return $LASTEXITCODE
}

function Assert-PhuzzBackupLocation {
    param([string]$Path)
    $full = [IO.Path]::GetFullPath($Path)
    $directory = [IO.DirectoryInfo]::new($full)
    while ($null -ne $directory) {
        if ($directory.FullName -eq $script:PhuzzBackupRepositoryRoot -or
            (Test-Path -LiteralPath (Join-Path $directory.FullName '.git'))) {
            throw 'Backup directory must be outside the repository.'
        }
        if ($directory.Exists -and ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Backup directory must not traverse a junction or symbolic link.'
        }
        $directory = $directory.Parent
    }
    return $full
}

function Initialize-PhuzzBackupDirectory {
    param([string]$Path)
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        [void][IO.Directory]::CreateDirectory($Path)
        & icacls $Path /inheritance:r /grant:r "*$($owner.Value):(OI)(CI)F" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Could not restrict backup directory permissions.' }
    }
    Assert-PhuzzBackupPermissions -Path $Path
}

function Assert-PhuzzBackupPermissions {
    param([string]$Path)
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $info = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    $acl = if ($PSVersionTable.PSVersion.Major -ge 6) {
        [IO.FileSystemAclExtensions]::GetAccessControl($info)
    } else {
        $info.GetAccessControl()
    }
    $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    if ($rules.Count -eq 0 -or
        @($rules | Where-Object { $_.IdentityReference -ne $owner -or $_.AccessControlType -ne 'Allow' }).Count -gt 0) {
        throw 'Backup permissions are not restricted to the current user.'
    }
    if ($info -is [IO.DirectoryInfo]) {
        $requiredInheritance = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
        $fullControl = [Security.AccessControl.FileSystemRights]::FullControl
        $inheritable = @($rules | Where-Object {
            ($_.InheritanceFlags -band $requiredInheritance) -eq $requiredInheritance -and
            ($_.FileSystemRights -band $fullControl) -eq $fullControl -and
            $_.PropagationFlags -eq 'None'
        })
        if (-not $acl.AreAccessRulesProtected -or $inheritable.Count -eq 0) {
            throw 'Backup directory permissions do not protect child files.'
        }
    }
}

function Test-PhuzzDatabaseBackup {
    param([string]$Path, [string]$TablePrefix, [int]$ExitCode = 0)
    # Signal each failed condition without putting SQL contents into the error.
    if ($ExitCode -ne 0) { throw "Database dump failed (exit code $ExitCode)." }
    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($file.Length -eq 0) { throw 'Database dump is empty.' }
    if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Backup file is a symbolic link.' }
    if ($TablePrefix -cnotmatch '^[A-Za-z0-9_]+$') { throw 'Invalid WordPress table prefix.' }
    $databaseHeader = $false
    $optionsTable = $false
    $last = ''
    $lineNumber = 0
    $optionsPattern = '^CREATE TABLE(?: IF NOT EXISTS)? `' + [regex]::Escape($TablePrefix + 'options') + '`\s*\('
    $reader = [IO.StreamReader]::new($file.FullName)
    try {
        while ($null -ne ($line = $reader.ReadLine())) {
            $lineNumber++
            if ($lineNumber -le 30 -and $line -cmatch '^-- Host:.*\sDatabase:\s*db\s*$') { $databaseHeader = $true }
            if ($line -cmatch $optionsPattern) { $optionsTable = $true }
            if (-not [string]::IsNullOrWhiteSpace($line)) { $last = $line }
        }
    } finally { $reader.Dispose() }
    if (-not $databaseHeader) { throw 'Database dump header does not identify database db.' }
    if ($last -cnotmatch '^-- Dump completed on\s+\S') { throw 'Database dump is incomplete.' }
    if (-not $optionsTable) { throw 'Database dump is missing the WordPress options table.' }
    return $true
}

function Get-PhuzzBackupHash {
    param([string]$Path)
    $stream = [IO.File]::OpenRead($Path)
    $hash = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($hash.ComputeHash($stream))).Replace('-', '').ToLowerInvariant() }
    finally { $hash.Dispose(); $stream.Dispose() }
}

function Test-PhuzzBaselineBackup {
    param([string]$Path, $Identity)
    $name = Split-Path -Leaf $Path
    $metadataPath = [IO.Path]::ChangeExtension($Path, '.json')
    if (-not (Test-Path -LiteralPath $metadataPath -PathType Leaf)) { throw "$name is missing its metadata." }
    Assert-PhuzzBackupPermissions -Path $Path
    Assert-PhuzzBackupPermissions -Path $metadataPath
    try { $metadata = Get-Content -Raw -LiteralPath $metadataPath -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "$name has invalid metadata." }
    foreach ($field in @('compose_project', 'compose_file', 'database', 'table_prefix')) {
        if ($metadata.$field -cne $Identity.$field) { throw "$name has a mismatched $field." }
    }
    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($metadata.size -ne $file.Length) { throw "$name has a mismatched size." }
    if ($metadata.sha256 -ne (Get-PhuzzBackupHash -Path $Path)) { throw "$name has a mismatched sha256." }
    try { return (Test-PhuzzDatabaseBackup -Path $Path -TablePrefix $Identity.table_prefix) }
    catch { throw "$name failed dump validation: $($_.Exception.Message)" }
}

function Backup-PhuzzDatabase {
    [CmdletBinding()]
    param(
        [string]$BackupDir = $(if ($env:ONLINE_DB_BACKUP_DIR) { $env:ONLINE_DB_BACKUP_DIR } else { Join-Path $env:USERPROFILE 'phuzz-db-backups' }),
        [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_-]+$')][string]$LegacyRunId,
        [int]$Keep = $(if ($env:ONLINE_DB_BACKUP_KEEP) { [int]$env:ONLINE_DB_BACKUP_KEEP } else { 3 }),
        [Parameter(Mandatory)][string[]]$ComposeArgs
    )
    if ($Keep -lt 1) { throw 'Backup retention must be a positive integer.' }
    $root = Assert-PhuzzBackupLocation -Path $BackupDir
    Initialize-PhuzzBackupDirectory -Path $root
    $identity = Get-PhuzzDatabaseIdentity -ComposeArgs $ComposeArgs
    if ($identity.compose_project -cnotmatch '^[a-z0-9][a-z0-9_-]*$' -or $identity.database -cne 'db' -or
        $identity.table_prefix -cnotmatch '^[A-Za-z0-9_]+$' -or -not $identity.compose_file -or -not $identity.siteurl) {
        throw 'Could not establish database identity.'
    }
    $directory = Assert-PhuzzBackupLocation -Path (Join-Path $root $identity.compose_project)
    Initialize-PhuzzBackupDirectory -Path $directory

    # A lock serializes baseline creation, temporary-file cleanup and rotation for this project.
    $lockPath = Join-Path $directory 'backup.lock'
    foreach ($entry in Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Backup directory contains a symbolic link.' }
    }
    $lock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try {
        foreach ($partial in Get-ChildItem -LiteralPath $directory -File -Force -ErrorAction Stop | Where-Object { $_.Name -match '^(baseline|run)-[A-Za-z0-9_-]+\.(sql|json)\.partial$' }) {
            Write-Verbose "Removing incomplete backup $($partial.Name)"
            Remove-Item -LiteralPath $partial.FullName -ErrorAction Stop
        }
        $baselines = @(Get-ChildItem -LiteralPath $directory -Filter 'baseline-*' -Force -ErrorAction Stop)
        if ($baselines.Count -eq 0) {
            $stem = 'baseline-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffffffZ')
        } else {
            $sql = @($baselines | Where-Object { -not $_.PSIsContainer -and $_.Extension -eq '.sql' })
            if ($baselines.Count -ne 2 -or $sql.Count -ne 1) { throw 'Baseline must contain exactly one SQL and metadata pair.' }
            [void](Test-PhuzzBaselineBackup -Path $sql[0].FullName -Identity $identity)
            $stem = 'run-' + $LegacyRunId
        }

        $sqlPath = Join-Path $directory ($stem + '.sql')
        $jsonPath = Join-Path $directory ($stem + '.json')
        if ((Test-Path -LiteralPath $sqlPath) -or (Test-Path -LiteralPath $jsonPath)) { throw 'Backup already exists for this run.' }
        $partialPath = $sqlPath + '.partial'
        $exitCode = Invoke-PhuzzDatabaseDump -Path $partialPath -ComposeArgs $ComposeArgs
        [void](Test-PhuzzDatabaseBackup -Path $partialPath -TablePrefix $identity.table_prefix -ExitCode $exitCode)
        Assert-PhuzzBackupPermissions -Path $partialPath
        $metadata = [ordered]@{
            compose_project = $identity.compose_project
            compose_file = $identity.compose_file
            database = $identity.database
            table_prefix = $identity.table_prefix
            siteurl = $identity.siteurl
            sha256 = Get-PhuzzBackupHash -Path $partialPath
            size = (Get-Item -LiteralPath $partialPath).Length
            created_at = [DateTime]::UtcNow.ToString('o')
        }
        $metadata | ConvertTo-Json -Compress | Set-Content -LiteralPath ($jsonPath + '.partial') -Encoding UTF8 -ErrorAction Stop
        [IO.File]::Move($partialPath, $sqlPath)
        [IO.File]::Move(($jsonPath + '.partial'), $jsonPath)
        [void](Test-PhuzzBaselineBackup -Path $sqlPath -Identity $identity)

        $runs = Get-ChildItem -LiteralPath $directory -Filter 'run-*.sql' -File -ErrorAction Stop |
            Where-Object { $_.Name -match '^run-[A-Za-z0-9_-]+\.sql$' } | Sort-Object LastWriteTimeUtc -Descending
        foreach ($old in @($runs | Select-Object -Skip $Keep)) {
            $oldMetadata = [IO.Path]::ChangeExtension($old.FullName, '.json')
            Remove-Item -LiteralPath $old.FullName -ErrorAction Stop
            if (Test-Path -LiteralPath $oldMetadata -PathType Leaf) { Remove-Item -LiteralPath $oldMetadata -ErrorAction Stop }
        }
        return (Split-Path -Leaf $sqlPath)
    } finally { $lock.Dispose() }
}
