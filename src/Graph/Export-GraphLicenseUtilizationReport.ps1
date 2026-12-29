#Requires -Version 7.0

<#
.SYNOPSIS
    Analisa a utilizacao de licencas (SKUs) do Microsoft 365 via Microsoft Graph.

.DESCRIPTION
    Conecta ao Microsoft Graph com permissoes minimas de leitura, coleta as SKUs contratadas
    (subscribedSkus) e metadados basicos da organizacao, calcula unidades habilitadas, atribuidas,
    disponiveis, suspensas, em alerta e o percentual de utilizacao de cada licenca.

    Exporta um relatorio JSON estruturado com classificacao de capacidade para apoiar governanca de
    custos (FinOps) e planejamento de renovacao no Microsoft 365.

.PARAMETER TenantId
    Identificador GUID do tenant ou dominio verificado do Microsoft Entra ID (exemplo:
    00000000-0000-0000-0000-000000000000 ou contoso.onmicrosoft.com).

.PARAMETER OutputPath
    Caminho do arquivo JSON de saida ou diretorio de destino onde sera gravado o arquivo
    graph-license-utilization-report.json.

.EXAMPLE
    .\Export-GraphLicenseUtilizationReport.ps1 -TenantId '00000000-0000-0000-0000-000000000000' -OutputPath './output/license-utilization.json'

    Coleta todas as SKUs do tenant e exporta o relatorio de utilizacao para
    ./output/license-utilization.json.

.EXAMPLE
    .\Export-GraphLicenseUtilizationReport.ps1 -TenantId '00000000-0000-0000-0000-000000000000' -OutputPath './output/graph' -WhatIf

    Executa a analise de licencas e simula a gravacao do relatorio no diretorio ./output/graph sem
    alterar o disco.

.NOTES
    Autor: Elliveltho Barbosa
    Permissoes Graph minimas (Delegated): Organization.Read.All, Directory.Read.All
    Modulos obrigatorios: Microsoft.Graph.Authentication, Microsoft.Graph.Identity.DirectoryManagement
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
    'Microsoft.Graph.Identity.DirectoryManagement'
)
$requiredScopes = @(
    'Organization.Read.All',
    'Directory.Read.All'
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

    $orgDisplayName = ''
    try {
        $orgInfo = Get-MgOrganization -Property 'id,displayName' -ErrorAction Stop | Select-Object -First 1
        $orgDisplayName = [string](Get-SafePropertyValue -InputObject $orgInfo -PropertyName 'DisplayName' -DefaultValue '')
    }
    catch {
        Write-Verbose "Nao foi possivel obter displayName da organizacao: $($_.Exception.Message)"
    }

    Write-Verbose 'Coletando SKUs de licencas contratadas (subscribedSkus)...'
    $rawSkus = @(Get-MgSubscribedSku -All -ErrorAction Stop)
    $skuReports = @()

    $totalEnabledAll = 0
    $totalAssignedAll = 0
    $totalSuspendedAll = 0
    $totalWarningAll = 0

    foreach ($sku in $rawSkus) {
        $prepaid = Get-SafePropertyValue -InputObject $sku -PropertyName 'PrepaidUnits'
        $enabledUnits = [int](Get-SafePropertyValue -InputObject $prepaid -PropertyName 'Enabled' -DefaultValue 0)
        $suspendedUnits = [int](Get-SafePropertyValue -InputObject $prepaid -PropertyName 'Suspended' -DefaultValue 0)
        $warningUnits = [int](Get-SafePropertyValue -InputObject $prepaid -PropertyName 'Warning' -DefaultValue 0)
        $lockedOutUnits = [int](Get-SafePropertyValue -InputObject $prepaid -PropertyName 'LockedOut' -DefaultValue 0)
        $assignedUnits = [int](Get-SafePropertyValue -InputObject $sku -PropertyName 'ConsumedUnits' -DefaultValue 0)
        $availableUnits = $enabledUnits - $assignedUnits

        $utilizationPercent = if ($enabledUnits -gt 0) {
            [Math]::Round(($assignedUnits / $enabledUnits) * 100, 2)
        }
        else {
            0.0
        }

        $capacityStatus = if ($enabledUnits -eq 0 -and $assignedUnits -gt 0) {
            'Sobre-alocado (sem unidades habilitadas)'
        }
        elseif ($enabledUnits -eq 0) {
            'Sem unidades habilitadas'
        }
        elseif ($availableUnits -lt 0) {
            'Sobre-alocado'
        }
        elseif ($utilizationPercent -ge 95) {
            'Critico (>=95%)'
        }
        elseif ($utilizationPercent -ge 85) {
            'Atencao (>=85%)'
        }
        elseif ($utilizationPercent -lt 50) {
            'Subutilizado (<50%)'
        }
        else {
            'Saudavel (50%-84%)'
        }

        $servicePlans = @(Get-SafePropertyValue -InputObject $sku -PropertyName 'ServicePlans' -DefaultValue @())

        $totalEnabledAll += $enabledUnits
        $totalAssignedAll += $assignedUnits
        $totalSuspendedAll += $suspendedUnits
        $totalWarningAll += $warningUnits

        $skuReports += [pscustomobject]@{
            skuId              = [string](Get-SafePropertyValue -InputObject $sku -PropertyName 'SkuId' -DefaultValue '')
            skuPartNumber      = [string](Get-SafePropertyValue -InputObject $sku -PropertyName 'SkuPartNumber' -DefaultValue '')
            capabilityStatus   = [string](Get-SafePropertyValue -InputObject $sku -PropertyName 'CapabilityStatus' -DefaultValue '')
            appliesTo          = [string](Get-SafePropertyValue -InputObject $sku -PropertyName 'AppliesTo' -DefaultValue '')
            enabledUnits       = $enabledUnits
            assignedUnits      = $assignedUnits
            availableUnits     = $availableUnits
            suspendedUnits     = $suspendedUnits
            warningUnits       = $warningUnits
            lockedOutUnits     = $lockedOutUnits
            utilizationPercent = $utilizationPercent
            capacityStatus     = $capacityStatus
            servicePlansCount  = $servicePlans.Count
        }
    }

    $sortedSkus = @($skuReports | Sort-Object -Property utilizationPercent, assignedUnits -Descending)
    $overallAvailable = $totalEnabledAll - $totalAssignedAll
    $overallUtilization = if ($totalEnabledAll -gt 0) {
        [Math]::Round(($totalAssignedAll / $totalEnabledAll) * 100, 2)
    }
    else {
        0.0
    }

    $summary = [pscustomobject]@{
        totalSkus                = $sortedSkus.Count
        totalEnabledUnits        = $totalEnabledAll
        totalAssignedUnits       = $totalAssignedAll
        totalAvailableUnits      = $overallAvailable
        totalSuspendedUnits      = $totalSuspendedAll
        totalWarningUnits        = $totalWarningAll
        overallUtilizationPercent = $overallUtilization
        criticalSkusCount        = @($sortedSkus | Where-Object { $_.capacityStatus -like 'Critico*' -or $_.capacityStatus -like 'Sobre-alocado*' }).Count
        underutilizedSkusCount   = @($sortedSkus | Where-Object { $_.capacityStatus -like 'Subutilizado*' }).Count
    }

    $report = [pscustomobject]@{
        metadata = [pscustomobject]@{
            reportName     = 'Microsoft Graph License Utilization Report'
            tenantId       = $TenantId
            organization   = $orgDisplayName
            generatedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
            requiredScopes = $requiredScopes
            schemaVersion  = '1.0'
        }
        summary  = $summary
        skus     = $sortedSkus
    }

    $jsonPath = Resolve-JsonOutputPath -PathInput $OutputPath -DefaultFileName 'graph-license-utilization-report.json'
    $jsonContent = $report | ConvertTo-Json -Depth 10

    if ($PSCmdlet.ShouldProcess($jsonPath, 'Gravar relatorio JSON de utilizacao de licencas')) {
        $parentDir = Split-Path -Path $jsonPath -Parent
        if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -Path $parentDir)) {
            New-Item -Path $parentDir -ItemType Directory -Force | Out-Null
        }
        Set-Content -Path $jsonPath -Value $jsonContent -Encoding UTF8 -ErrorAction Stop
        Write-Verbose "Relatorio JSON gravado em '$jsonPath'."
    }

    Write-Output ([pscustomobject]@{
        tenantId                  = $TenantId
        totalSkus                 = $summary.totalSkus
        overallUtilizationPercent = $summary.overallUtilizationPercent
        jsonPath                  = $jsonPath
    })
}
finally {
    if ($connectedByScript) {
        Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
        Write-Verbose 'Sessao Microsoft Graph desconectada pelo script.'
    }
}
