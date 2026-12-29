#Requires -Version 7.0

<#
.SYNOPSIS
    Inventaria o uso de armazenamento (MB/GB), cota, percentual utilizado, template e proprietário das Site Collections do SharePoint Online.

.DESCRIPTION
    Conecta-se ao SharePoint Online Admin Center via PnP.PowerShell utilizando autenticação interativa com
    ClientId dedicado. Coleta métricas de consumo e capacidade de armazenamento de cada Site Collection,
    calcula o percentual de cota utilizado e registra metadados de propriedade e template para apoiar
    governança de capacidade e finops no Microsoft 365.

.PARAMETER AdminUrl
    URL do SharePoint Online Admin Center no formato https://<tenant>-admin.sharepoint.com.

.PARAMETER ClientId
    Application (Client) ID (GUID) do App Registration no Microsoft Entra ID configurado para PnP.PowerShell.

.PARAMETER OutputPath
    Caminho do arquivo de saída (.csv ou .json) onde o relatório de armazenamento será exportado.

.PARAMETER IncludeOneDriveSites
    Quando especificado, inclui sites pessoais de OneDrive for Business no inventário.

.EXAMPLE
    .\Get-SpoSiteStorageAndOwnerReport.ps1 `
        -AdminUrl 'https://contoso-admin.sharepoint.com' `
        -ClientId '00000000-0000-0000-0000-000000000000' `
        -OutputPath '.\output\spo-storage-report.csv'

    Gera o inventário de uso de armazenamento e proprietários de todas as Site Collections em CSV UTF-8.

.EXAMPLE
    .\Get-SpoSiteStorageAndOwnerReport.ps1 `
        -AdminUrl 'https://contoso-admin.sharepoint.com' `
        -ClientId '00000000-0000-0000-0000-000000000000' `
        -OutputPath '.\output\spo-storage-report.json' `
        -WhatIf

    Simula a execução e a gravação do relatório em JSON sem estabelecer conexão remota nem criar arquivos.

.NOTES
    Autor           : Elliveltho Barbosa
    Versão          : 1.0.0
    Requisitos      : PowerShell 7.0+, módulo PnP.PowerShell (v2+/v3+)
    Menor Privilégio: Role "SharePoint Administrator" ou "Global Reader" (conforme suporte da permissão delegada)
                      e permissão delegada "Sites.Read.All" no App Registration.
    Observação      : Coleta estritamente read-only. Requer ClientId próprio do tenant.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param (
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^https://.+-admin\.sharepoint\.com/?$')]
    [string]$AdminUrl,

    [Parameter(Mandatory = $true)]
    [guid]$ClientId,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath,

    [Parameter(Mandatory = $false)]
    [switch]$IncludeOneDriveSites
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-RequiredModules {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string[]]$ModuleNames
    )

    foreach ($moduleName in $ModuleNames) {
        $installedModule = Get-Module -ListAvailable -Name $moduleName |
            Sort-Object -Property Version -Descending |
            Select-Object -First 1

        if ($null -eq $installedModule) {
            throw "Módulo obrigatório '$moduleName' não encontrado. Instale com: Install-Module -Name $moduleName -Scope CurrentUser"
        }

        Write-Verbose "Módulo validado: $moduleName (v$($installedModule.Version))."
        Import-Module -Name $moduleName -ErrorAction Stop
    }
}

function Get-SafePropertyValue {
    param (
        [Parameter(Mandatory = $true)]
        [object]$InputObject,

        [Parameter(Mandatory = $true)]
        [string]$PropertyName,

        [AllowNull()]
        [object]$DefaultValue = $null
    )

    $prop = $InputObject.PSObject.Properties[$PropertyName]
    if ($null -ne $prop) {
        return $prop.Value
    }

    return $DefaultValue
}

Assert-RequiredModules -ModuleNames @('PnP.PowerShell')

$resolvedOutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$outputDirectory = Split-Path -Path $resolvedOutputPath -Parent
$extension = [System.IO.Path]::GetExtension($resolvedOutputPath).ToLowerInvariant()

if ($extension -notin @('.csv', '.json')) {
    throw "Extensão de saída não suportada ('$extension'). Utilize '.csv' ou '.json'."
}

$sessionConnected = $false
$results = [System.Collections.Generic.List[object]]::new()

try {
    if ($PSCmdlet.ShouldProcess($AdminUrl, "Conectar ao SharePoint Admin via PnP.PowerShell (ClientId: $ClientId) e coletar uso de armazenamento")) {
        Connect-PnPOnline -Url $AdminUrl -ClientId $ClientId.Guid -Interactive -ErrorAction Stop
        $sessionConnected = $true

        $sites = Get-PnPTenantSite -IncludeOneDriveSites:$IncludeOneDriveSites -Detailed -ErrorAction Stop

        foreach ($site in $sites) {
            $usedMb = [double](Get-SafePropertyValue -InputObject $site -PropertyName 'StorageUsageCurrent' -DefaultValue 0)
            $quotaMb = [double](Get-SafePropertyValue -InputObject $site -PropertyName 'StorageQuota' -DefaultValue 0)
            $warningMb = [double](Get-SafePropertyValue -InputObject $site -PropertyName 'StorageQuotaWarningLevel' -DefaultValue 0)

            $usedGb = [math]::Round($usedMb / 1024, 2)
            $quotaGb = [math]::Round($quotaMb / 1024, 2)
            $percentUsed = if ($quotaMb -gt 0) {
                [math]::Round(($usedMb / $quotaMb) * 100, 2)
            }
            else {
                0
            }

            $ownerValue = [string](Get-SafePropertyValue -InputObject $site -PropertyName 'Owner')
            if ([string]::IsNullOrWhiteSpace($ownerValue)) {
                $ownerValue = [string](Get-SafePropertyValue -InputObject $site -PropertyName 'OwnerEmail')
            }

            $results.Add([PSCustomObject]@{
                Title                    = [string](Get-SafePropertyValue -InputObject $site -PropertyName 'Title')
                Url                      = [string](Get-SafePropertyValue -InputObject $site -PropertyName 'Url')
                Template                 = [string](Get-SafePropertyValue -InputObject $site -PropertyName 'Template')
                Owner                    = $ownerValue
                StorageUsedMB            = [math]::Round($usedMb, 2)
                StorageUsedGB            = $usedGb
                StorageQuotaMB           = [math]::Round($quotaMb, 2)
                StorageQuotaGB           = $quotaGb
                StorageWarningLevelMB    = [math]::Round($warningMb, 2)
                PercentUsed              = $percentUsed
                LockState                = [string](Get-SafePropertyValue -InputObject $site -PropertyName 'LockState')
                LastContentModifiedDate  = Get-SafePropertyValue -InputObject $site -PropertyName 'LastContentModifiedDate'
            })
        }

        $sortedResults = $results | Sort-Object -Property StorageUsedMB -Descending

        if (-not [string]::IsNullOrWhiteSpace($outputDirectory) -and -not (Test-Path -LiteralPath $outputDirectory)) {
            if ($PSCmdlet.ShouldProcess($outputDirectory, 'Criar diretório de saída')) {
                [void](New-Item -Path $outputDirectory -ItemType Directory -Force)
            }
        }

        if ($PSCmdlet.ShouldProcess($resolvedOutputPath, "Exportar métricas de armazenamento de $($results.Count) Site Collections")) {
            if ($extension -eq '.json') {
                $totalUsedGb = [math]::Round(($results | Measure-Object -Property StorageUsedGB -Sum).Sum, 2)
                $payload = [PSCustomObject]@{
                    GeneratedAtUtc       = (Get-Date).ToUniversalTime().ToString('o')
                    AdminUrl             = $AdminUrl
                    IncludeOneDriveSites = [bool]$IncludeOneDriveSites
                    TotalSites           = $results.Count
                    TotalStorageUsedGB   = $totalUsedGb
                    Sites                = @($sortedResults)
                }
                $payload | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $resolvedOutputPath -Encoding utf8
            }
            else {
                $sortedResults | Export-Csv -LiteralPath $resolvedOutputPath -NoTypeInformation -Encoding utf8
            }

            Write-Output "Relatório de armazenamento concluído. Sites inventariados: $($results.Count). Arquivo: $resolvedOutputPath"
        }
    }
}
finally {
    if ($sessionConnected) {
        Disconnect-PnPOnline -ErrorAction SilentlyContinue
        Write-Verbose 'Sessão PnP.PowerShell encerrada com segurança.'
    }
}
