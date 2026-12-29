#Requires -Version 7.0

<#
.SYNOPSIS
    Identifica dispositivos gerenciados do Microsoft Intune sem sincronizacao recente (stale devices).

.DESCRIPTION
    Conecta ao Microsoft Graph com permissoes minimas de leitura, avalia a data da ultima
    sincronizacao (lastSyncDateTime) de todos os endpoints gerenciados pelo Intune e identifica
    dispositivos inativos ha mais de InactiveDays dias (ou que nunca sincronizaram).

    Exporta um relatorio JSON estruturado com classificacao por severidade e distribuicao por sistema
    operacional para apoiar rotinas de higiene e limpeza de endpoints.

.PARAMETER TenantId
    Identificador GUID do tenant ou dominio verificado do Microsoft Entra ID (exemplo:
    00000000-0000-0000-0000-000000000000 ou contoso.onmicrosoft.com).

.PARAMETER InactiveDays
    Limite de dias sem sincronizacao para considerar um dispositivo obsoleto (intervalo valido: 7 a 365).

.PARAMETER OutputPath
    Caminho do arquivo JSON de saida ou diretorio de destino onde sera gravado o arquivo
    intune-stale-devices-report.json.

.EXAMPLE
    .\Export-IntuneStaleDevicesReport.ps1 -TenantId '00000000-0000-0000-0000-000000000000' -InactiveDays 60 -OutputPath './output/intune-stale-60d.json'

    Identifica dispositivos sem sincronizacao ha mais de 60 dias e exporta o relatorio JSON para
    ./output/intune-stale-60d.json.

.EXAMPLE
    .\Export-IntuneStaleDevicesReport.ps1 -TenantId '00000000-0000-0000-0000-000000000000' -InactiveDays 90 -OutputPath './output/intune' -WhatIf

    Simula a geracao do relatorio de dispositivos inativos ha mais de 90 dias sem gravar arquivos em
    disco.

.NOTES
    Autor: Elliveltho Barbosa
    Permissoes Graph minimas (Delegated): DeviceManagementManagedDevices.Read.All
    Modulos obrigatorios: Microsoft.Graph.Authentication, Microsoft.Graph.DeviceManagement
    Politica Zero-Leak: Este script nao armazena credenciais, tokens, tenants ou dados reais.
    Utilize apenas placeholders oficiais em exemplos, testes e documentacao.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true, HelpMessage = 'GUID do tenant ou dominio verificado do Entra ID.')]
    [ValidateNotNullOrEmpty()]
    [ValidatePattern('^(?i)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[a-z0-9-]+(\.[a-z0-9-]+)+)$')]
    [string]$TenantId,

    [Parameter(Mandatory = $true, HelpMessage = 'Quantidade minima de dias sem sincronizacao (7 a 365).')]
    [ValidateRange(7, 365)]
    [int]$InactiveDays,

    [Parameter(Mandatory = $true, HelpMessage = 'Caminho do arquivo .json ou diretorio de destino.')]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-RequiredModules {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string[]]$Modules
    )

    foreach ($mod in $Modules) {
        $installed = Get-Module -ListAvailable -Name $mod | Sort-Object -Property Version -Descending | Select-Object -First 1
        if ($null -eq $installed) {
            throw "Modulo obrigatorio '$mod' nao encontrado neste ambiente. Instale-o com: Install-Module -Name $mod -Scope CurrentUser"
        }
        Write-Verbose "Modulo '$mod' localizado (versao $($installed.Version))."
    }
}

function Get-SafePropertyValue {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object]$InputObject,

        [Parameter(Mandatory = $true)]
        [string]$PropertyName,

        [AllowNull()]
        [object]$DefaultValue = $null
    )

    if ($null -eq $InputObject) {
        return $DefaultValue
    }

    if ($InputObject -is [System.Collections.IDictionary]) {
        if ($InputObject.Contains($PropertyName)) {
            $val = $InputObject[$PropertyName]
            if ($null -ne $val) {
                return $val
            }
        }
        return $DefaultValue
    }

    $prop = $InputObject.PSObject.Properties[$PropertyName]
    if ($null -ne $prop -and $null -ne $prop.Value) {
        return $prop.Value
    }

    return $DefaultValue
}

function Resolve-JsonOutputPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$PathInput,

        [Parameter(Mandatory = $true)]
        [string]$DefaultFileName
    )

    $trimmed = $PathInput.Trim()
    if ([System.IO.Path]::GetExtension($trimmed) -ieq '.json') {
        return $trimmed
    }
    return (Join-Path -Path $trimmed -ChildPath $DefaultFileName)
}

$requiredModules = @(
    'Microsoft.Graph.Authentication',
    'Microsoft.Graph.DeviceManagement'
)
$requiredScopes = @(
    'DeviceManagementManagedDevices.Read.All'
)

Assert-RequiredModules -Modules $requiredModules

$connectedByScript = $false
try {
    $existingContext = Get-MgContext -ErrorAction SilentlyContinue
    if ($null -eq $existingContext) {
        Write-Verbose "Conectando ao Microsoft Graph no tenant '$TenantId'."
        Connect-MgGraph -TenantId $TenantId -Scopes $requiredScopes -NoWelcome -ErrorAction Stop | Out-Null
        $connectedByScript = $true
    }
    else {
        if ($existingContext.TenantId -ne $TenantId) {
            throw "Ja existe uma sessao Microsoft Graph ativa para o tenant '$($existingContext.TenantId)'. Execute Disconnect-MgGraph antes de conectar ao tenant '$TenantId'."
        }
        $currentScopes = @($existingContext.Scopes)
        $missingScopes = @($requiredScopes | Where-Object { $currentScopes -notcontains $_ })
        if ($missingScopes.Count -gt 0) {
            throw "A sessao Microsoft Graph atual nao possui os escopos minimos exigidos: $($missingScopes -join ', ')."
        }
    }

    $selectProps = @(
        'id',
        'deviceName',
        'operatingSystem',
        'osVersion',
        'complianceState',
        'isEncrypted',
        'managedDeviceOwnerType',
        'managementAgent',
        'lastSyncDateTime',
        'enrolledDateTime',
        'manufacturer',
        'model'
    ) -join ','

    Write-Verbose 'Coletando dispositivos gerenciados do Microsoft Intune...'
    $rawDevices = @(Get-MgDeviceManagementManagedDevice -All -Property $selectProps -ErrorAction Stop)

    $nowUtc = (Get-Date).ToUniversalTime()
    $cutoffUtc = $nowUtc.AddDays(-$InactiveDays)
    $staleDevices = @()

    foreach ($d in $rawDevices) {
        $lastSyncRaw = Get-SafePropertyValue -InputObject $d -PropertyName 'LastSyncDateTime'
        $hasValidSync = ($null -ne $lastSyncRaw -and ([datetime]$lastSyncRaw).Year -gt 1900)
        $isStale = $false
        $daysSinceSync = $null
        $lastSyncIso = $null

        if (-not $hasValidSync) {
            $isStale = $true
        }
        else {
            $lastSyncUtc = ([datetime]$lastSyncRaw).ToUniversalTime()
            $lastSyncIso = $lastSyncUtc.ToString('o')
            if ($lastSyncUtc -lt $cutoffUtc) {
                $isStale = $true
                $daysSinceSync = [Math]::Floor(($nowUtc - $lastSyncUtc).TotalDays)
            }
        }

        if (-not $isStale) {
            continue
        }

        $severityBucket = if (-not $hasValidSync) {
            'Nunca sincronizado'
        }
        elseif ($daysSinceSync -gt 180) {
            'Critico (>180d)'
        }
        elseif ($daysSinceSync -gt 90) {
            'Alto (91-180d)'
        }
        elseif ($daysSinceSync -gt 30) {
            'Moderado (31-90d)'
        }
        else {
            'Atencao (7-30d)'
        }

        $osName = [string](Get-SafePropertyValue -InputObject $d -PropertyName 'OperatingSystem' -DefaultValue 'Unknown')
        if ([string]::IsNullOrWhiteSpace($osName)) { $osName = 'Unknown' }

        $ownerType = [string](Get-SafePropertyValue -InputObject $d -PropertyName 'ManagedDeviceOwnerType' -DefaultValue 'unknown')
        if ([string]::IsNullOrWhiteSpace($ownerType)) { $ownerType = 'unknown' }

        $enrolledRaw = Get-SafePropertyValue -InputObject $d -PropertyName 'EnrolledDateTime'

        $staleDevices += [pscustomobject]@{
            id                     = [string](Get-SafePropertyValue -InputObject $d -PropertyName 'Id' -DefaultValue '')
            deviceName             = [string](Get-SafePropertyValue -InputObject $d -PropertyName 'DeviceName' -DefaultValue '')
            operatingSystem        = $osName
            osVersion              = [string](Get-SafePropertyValue -InputObject $d -PropertyName 'OsVersion' -DefaultValue '')
            complianceState        = [string](Get-SafePropertyValue -InputObject $d -PropertyName 'ComplianceState' -DefaultValue 'unknown')
            isEncrypted            = Get-SafePropertyValue -InputObject $d -PropertyName 'IsEncrypted' -DefaultValue $null
            managedDeviceOwnerType = $ownerType
            managementAgent        = [string](Get-SafePropertyValue -InputObject $d -PropertyName 'ManagementAgent' -DefaultValue '')
            manufacturer           = [string](Get-SafePropertyValue -InputObject $d -PropertyName 'Manufacturer' -DefaultValue '')
            model                  = [string](Get-SafePropertyValue -InputObject $d -PropertyName 'Model' -DefaultValue '')
            enrolledDateTimeUtc    = if ($null -ne $enrolledRaw -and ([datetime]$enrolledRaw).Year -gt 1900) { ([datetime]$enrolledRaw).ToUniversalTime().ToString('o') } else { $null }
            lastSyncDateTimeUtc    = $lastSyncIso
            daysSinceLastSync      = $daysSinceSync
            severityBucket         = $severityBucket
        }
    }

    $sortedStale = @(
        $staleDevices |
        Sort-Object -Property @{ Expression = { if ($null -eq $_.daysSinceLastSync) { [int]::MaxValue } else { [int]$_.daysSinceLastSync } }; Descending = $true }, deviceName
    )

    $totalManaged = $rawDevices.Count
    $totalStale = $sortedStale.Count
    $stalePercent = if ($totalManaged -gt 0) { [Math]::Round(($totalStale / $totalManaged) * 100, 2) } else { 0.0 }

    $bySeverity = @(
        $sortedStale |
        Group-Object -Property severityBucket |
        ForEach-Object {
            [pscustomobject]@{
                severityBucket = $_.Name
                count          = @($_.Group).Count
            }
        } |
        Sort-Object -Property count -Descending
    )

    $byOs = @(
        $sortedStale |
        Group-Object -Property operatingSystem |
        ForEach-Object {
            [pscustomobject]@{
                operatingSystem = $_.Name
                count           = @($_.Group).Count
            }
        } |
        Sort-Object -Property count -Descending
    )

    $byOwnerType = @(
        $sortedStale |
        Group-Object -Property managedDeviceOwnerType |
        ForEach-Object {
            [pscustomobject]@{
                ownerType = $_.Name
                count     = @($_.Group).Count
            }
        } |
        Sort-Object -Property count -Descending
    )

    $summary = [pscustomobject]@{
        totalManagedDevices = $totalManaged
        totalStaleDevices   = $totalStale
        stalePercent        = $stalePercent
        inactiveThresholdDays = $InactiveDays
        cutoffDateUtc       = $cutoffUtc.ToString('o')
        bySeverity          = $bySeverity
        byOperatingSystem   = $byOs
        byOwnerType         = $byOwnerType
    }

    $report = [pscustomobject]@{
        metadata     = [pscustomobject]@{
            reportName     = 'Intune Stale Devices Hygiene Report'
            tenantId       = $TenantId
            generatedAtUtc = $nowUtc.ToString('o')
            requiredScopes = $requiredScopes
            schemaVersion  = '1.0'
        }
        summary      = $summary
        staleDevices = $sortedStale
    }

    $jsonPath = Resolve-JsonOutputPath -PathInput $OutputPath -DefaultFileName 'intune-stale-devices-report.json'
    $jsonContent = $report | ConvertTo-Json -Depth 10

    if ($PSCmdlet.ShouldProcess($jsonPath, 'Gravar relatorio JSON de dispositivos obsoletos do Intune')) {
        $parentDir = Split-Path -Path $jsonPath -Parent
        if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -Path $parentDir)) {
            New-Item -Path $parentDir -ItemType Directory -Force | Out-Null
        }
        Set-Content -Path $jsonPath -Value $jsonContent -Encoding UTF8 -ErrorAction Stop
        Write-Verbose "Relatorio JSON gravado em '$jsonPath'."
    }

    Write-Output ([pscustomobject]@{
        tenantId            = $TenantId
        totalManagedDevices = $totalManaged
        totalStaleDevices   = $totalStale
        stalePercent        = $stalePercent
        jsonPath            = $jsonPath
    })
}
finally {
    if ($connectedByScript) {
        Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
        Write-Verbose 'Sessao Microsoft Graph desconectada pelo script.'
    }
}
