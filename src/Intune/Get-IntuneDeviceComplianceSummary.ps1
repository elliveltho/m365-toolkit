#Requires -Version 7.0

<#
.SYNOPSIS
    Consolida o resumo de conformidade e criptografia dos endpoints gerenciados no Microsoft Intune.

.DESCRIPTION
    Conecta ao Microsoft Graph com permissao minima de leitura de dispositivos gerenciados, coleta o
    estado de conformidade, sistema operacional, tipo de propriedade e status de criptografia dos
    endpoints cadastrados no Microsoft Intune e exporta um relatorio JSON executivo contendo taxas
    de conformidade por plataforma e relacao de dispositivos que exigem remediacao.

.PARAMETER TenantId
    Identificador GUID do tenant ou dominio verificado do Microsoft Entra ID (exemplo:
    00000000-0000-0000-0000-000000000000 ou contoso.onmicrosoft.com).

.PARAMETER OutputPath
    Caminho do arquivo JSON de saida ou diretorio de destino onde sera gravado o arquivo
    intune-device-compliance-summary.json.

.EXAMPLE
    .\Get-IntuneDeviceComplianceSummary.ps1 -TenantId '00000000-0000-0000-0000-000000000000' -OutputPath './output/intune-compliance.json'

    Coleta os indicadores de conformidade e criptografia do Intune e grava o resumo executivo em
    ./output/intune-compliance.json.

.EXAMPLE
    .\Get-IntuneDeviceComplianceSummary.ps1 -TenantId '00000000-0000-0000-0000-000000000000' -OutputPath './output/intune' -WhatIf

    Processa os indicadores do Intune e exibe o arquivo que seria criado no diretorio ./output/intune
    sem gravar dados em disco.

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

function Get-Percentage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$Part,

        [Parameter(Mandatory = $true)]
        [int]$Total
    )

    if ($Total -le 0) {
        return 0.0
    }
    return [Math]::Round(($Part / $Total) * 100, 2)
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
        'managementAgent',
        'managedDeviceOwnerType',
        'lastSyncDateTime',
        'enrolledDateTime',
        'model',
        'manufacturer'
    ) -join ','

    Write-Verbose 'Coletando dispositivos gerenciados do Microsoft Intune...'
    $rawDevices = @(Get-MgDeviceManagementManagedDevice -All -Property $selectProps -ErrorAction Stop)

    $devices = @()
    foreach ($d in $rawDevices) {
        $osName = [string](Get-SafePropertyValue -InputObject $d -PropertyName 'OperatingSystem' -DefaultValue 'Unknown')
        if ([string]::IsNullOrWhiteSpace($osName)) { $osName = 'Unknown' }

        $complianceRaw = [string](Get-SafePropertyValue -InputObject $d -PropertyName 'ComplianceState' -DefaultValue 'unknown')
        if ([string]::IsNullOrWhiteSpace($complianceRaw)) { $complianceRaw = 'unknown' }

        $encryptedVal = Get-SafePropertyValue -InputObject $d -PropertyName 'IsEncrypted' -DefaultValue $null
        $encryptionStatus = if ($null -eq $encryptedVal) {
            'unknown'
        }
        elseif ([bool]$encryptedVal) {
            'encrypted'
        }
        else {
            'notEncrypted'
        }

        $ownerType = [string](Get-SafePropertyValue -InputObject $d -PropertyName 'ManagedDeviceOwnerType' -DefaultValue 'unknown')
        if ([string]::IsNullOrWhiteSpace($ownerType)) { $ownerType = 'unknown' }

        $lastSyncRaw = Get-SafePropertyValue -InputObject $d -PropertyName 'LastSyncDateTime'
        $enrolledRaw = Get-SafePropertyValue -InputObject $d -PropertyName 'EnrolledDateTime'

        $devices += [pscustomobject]@{
            id                     = [string](Get-SafePropertyValue -InputObject $d -PropertyName 'Id' -DefaultValue '')
            deviceName             = [string](Get-SafePropertyValue -InputObject $d -PropertyName 'DeviceName' -DefaultValue '')
            operatingSystem        = $osName
            osVersion              = [string](Get-SafePropertyValue -InputObject $d -PropertyName 'OsVersion' -DefaultValue '')
            complianceState        = $complianceRaw
            encryptionStatus       = $encryptionStatus
            managedDeviceOwnerType = $ownerType
            managementAgent        = [string](Get-SafePropertyValue -InputObject $d -PropertyName 'ManagementAgent' -DefaultValue '')
            manufacturer           = [string](Get-SafePropertyValue -InputObject $d -PropertyName 'Manufacturer' -DefaultValue '')
            model                  = [string](Get-SafePropertyValue -InputObject $d -PropertyName 'Model' -DefaultValue '')
            lastSyncDateTimeUtc    = if ($null -ne $lastSyncRaw -and ([datetime]$lastSyncRaw).Year -gt 1900) { ([datetime]$lastSyncRaw).ToUniversalTime().ToString('o') } else { $null }
            enrolledDateTimeUtc    = if ($null -ne $enrolledRaw -and ([datetime]$enrolledRaw).Year -gt 1900) { ([datetime]$enrolledRaw).ToUniversalTime().ToString('o') } else { $null }
        }
    }

    $totalDevices = $devices.Count
    $compliantCount = @($devices | Where-Object { $_.complianceState -eq 'compliant' }).Count
    $nonCompliantCount = @($devices | Where-Object { $_.complianceState -eq 'noncompliant' }).Count
    $inGracePeriodCount = @($devices | Where-Object { $_.complianceState -eq 'inGracePeriod' }).Count
    $configManagerCount = @($devices | Where-Object { $_.complianceState -eq 'configManager' }).Count
    $unknownComplianceCount = @($devices | Where-Object { $_.complianceState -eq 'unknown' }).Count
    $otherComplianceCount = $totalDevices - ($compliantCount + $nonCompliantCount + $inGracePeriodCount + $configManagerCount + $unknownComplianceCount)

    $encryptedCount = @($devices | Where-Object { $_.encryptionStatus -eq 'encrypted' }).Count
    $notEncryptedCount = @($devices | Where-Object { $_.encryptionStatus -eq 'notEncrypted' }).Count
    $unknownEncryptionCount = @($devices | Where-Object { $_.encryptionStatus -eq 'unknown' }).Count

    $byOperatingSystem = @(
        $devices |
        Group-Object -Property operatingSystem |
        ForEach-Object {
            $group = @($_.Group)
            $osTotal = $group.Count
            $osCompliant = @($group | Where-Object { $_.complianceState -eq 'compliant' }).Count
            $osNonCompliant = @($group | Where-Object { $_.complianceState -eq 'noncompliant' }).Count
            $osGrace = @($group | Where-Object { $_.complianceState -eq 'inGracePeriod' }).Count
            $osEncrypted = @($group | Where-Object { $_.encryptionStatus -eq 'encrypted' }).Count
            $osNotEncrypted = @($group | Where-Object { $_.encryptionStatus -eq 'notEncrypted' }).Count

            [pscustomobject]@{
                operatingSystem       = $_.Name
                totalDevices          = $osTotal
                compliantCount        = $osCompliant
                nonCompliantCount     = $osNonCompliant
                inGracePeriodCount    = $osGrace
                otherComplianceCount  = $osTotal - ($osCompliant + $osNonCompliant + $osGrace)
                complianceRatePercent = Get-Percentage -Part $osCompliant -Total $osTotal
                encryptedCount        = $osEncrypted
                notEncryptedCount     = $osNotEncrypted
                unknownEncryptionCount = $osTotal - ($osEncrypted + $osNotEncrypted)
                encryptionRatePercent = Get-Percentage -Part $osEncrypted -Total $osTotal
            }
        } |
        Sort-Object -Property totalDevices -Descending
    )

    $byEncryptionStatus = @(
        $devices |
        Group-Object -Property encryptionStatus |
        ForEach-Object {
            $grpCount = @($_.Group).Count
            [pscustomobject]@{
                status  = $_.Name
                count   = $grpCount
                percent = Get-Percentage -Part $grpCount -Total $totalDevices
            }
        } |
        Sort-Object -Property count -Descending
    )

    $byOwnerType = @(
        $devices |
        Group-Object -Property managedDeviceOwnerType |
        ForEach-Object {
            $grpCount = @($_.Group).Count
            [pscustomobject]@{
                ownerType = $_.Name
                count     = $grpCount
                percent   = Get-Percentage -Part $grpCount -Total $totalDevices
            }
        } |
        Sort-Object -Property count -Descending
    )

    $attentionDevices = @(
        $devices |
        Where-Object { $_.complianceState -eq 'noncompliant' -or $_.encryptionStatus -eq 'notEncrypted' } |
        Sort-Object -Property operatingSystem, deviceName
    )

    $summary = [pscustomobject]@{
        totalDevices           = $totalDevices
        compliantCount         = $compliantCount
        nonCompliantCount      = $nonCompliantCount
        inGracePeriodCount     = $inGracePeriodCount
        configManagerCount     = $configManagerCount
        unknownComplianceCount = $unknownComplianceCount
        otherComplianceCount   = $otherComplianceCount
        complianceRatePercent  = Get-Percentage -Part $compliantCount -Total $totalDevices
        encryptedCount         = $encryptedCount
        notEncryptedCount      = $notEncryptedCount
        unknownEncryptionCount = $unknownEncryptionCount
        encryptionRatePercent  = Get-Percentage -Part $encryptedCount -Total $totalDevices
        attentionDevicesCount  = $attentionDevices.Count
    }

    $report = [pscustomobject]@{
        metadata           = [pscustomobject]@{
            reportName     = 'Intune Device Compliance and Encryption Summary'
            tenantId       = $TenantId
            generatedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
            requiredScopes = $requiredScopes
            schemaVersion  = '1.0'
        }
        executiveSummary   = $summary
        byOperatingSystem  = $byOperatingSystem
        byEncryptionStatus = $byEncryptionStatus
        byOwnerType        = $byOwnerType
        attentionDevices   = $attentionDevices
    }

    $jsonPath = Resolve-JsonOutputPath -PathInput $OutputPath -DefaultFileName 'intune-device-compliance-summary.json'
    $jsonContent = $report | ConvertTo-Json -Depth 10

    if ($PSCmdlet.ShouldProcess($jsonPath, 'Gravar resumo JSON de conformidade do Intune')) {
        $parentDir = Split-Path -Path $jsonPath -Parent
        if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -Path $parentDir)) {
            New-Item -Path $parentDir -ItemType Directory -Force | Out-Null
        }
        Set-Content -Path $jsonPath -Value $jsonContent -Encoding UTF8 -ErrorAction Stop
        Write-Verbose "Relatorio JSON gravado em '$jsonPath'."
    }

    Write-Output ([pscustomobject]@{
        tenantId              = $TenantId
        totalDevices          = $totalDevices
        complianceRatePercent = $summary.complianceRatePercent
        encryptionRatePercent = $summary.encryptionRatePercent
        jsonPath              = $jsonPath
    })
}
finally {
    if ($connectedByScript) {
        Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
        Write-Verbose 'Sessao Microsoft Graph desconectada pelo script.'
    }
}
