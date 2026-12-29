#Requires -Version 7.0

<#
.SYNOPSIS
    Audita configurações de compartilhamento externo (SharingCapability) e metadados de governança das Site Collections no SharePoint Online.

.DESCRIPTION
    Conecta-se ao SharePoint Online Admin Center utilizando PnP.PowerShell com autenticação interativa via
    App Registration dedicado (ClientId). Coleta o nível de SharingCapability e metadados relevantes de
    governança (proprietário, template, status de bloqueio, políticas de acesso condicional, links anônimos,
    rótulo de sensibilidade e data da última modificação) para todas as Site Collections do tenant.

.PARAMETER AdminUrl
    URL do SharePoint Online Admin Center no formato https://<tenant>-admin.sharepoint.com.

.PARAMETER ClientId
    Application (Client) ID (GUID) do App Registration no Microsoft Entra ID configurado para PnP.PowerShell.

.PARAMETER OutputPath
    Caminho do arquivo de saída (.csv ou .json) onde o relatório de auditoria será exportado.

.PARAMETER IncludeOneDriveSites
    Quando especificado, inclui sites pessoais de OneDrive for Business na listagem.

.EXAMPLE
    .\Export-SpoExternalSharingAudit.ps1 `
        -AdminUrl 'https://contoso-admin.sharepoint.com' `
        -ClientId '00000000-0000-0000-0000-000000000000' `
        -OutputPath '.\output\spo-external-sharing-audit.csv'

    Audita todas as Site Collections (exceto OneDrive pessoal) e exporta para CSV UTF-8.

.EXAMPLE
    .\Export-SpoExternalSharingAudit.ps1 `
        -AdminUrl 'https://contoso-admin.sharepoint.com' `
        -ClientId '00000000-0000-0000-0000-000000000000' `
        -OutputPath '.\output\spo-external-sharing-audit.json' `
        -IncludeOneDriveSites `
        -WhatIf

    Simula a auditoria incluindo sites de OneDrive com saída prevista em JSON, sem conectar ou gravar arquivos.

.NOTES
    Autor           : Elliveltho Barbosa
    Versão          : 1.0.0
    Requisitos      : PowerShell 7.0+, módulo PnP.PowerShell (v2+/v3+)
    Menor Privilégio: Role "SharePoint Administrator" ou "Global Reader" (conforme suporte da permissão delegada)
                      e permissão delegada "Sites.Read.All" / "SharePointTenantSettings.Read.All" no App Registration.
    Observação      : Auditoria estritamente read-only. Requer ClientId próprio do tenant (sem secrets em código).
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
    if ($PSCmdlet.ShouldProcess($AdminUrl, "Conectar ao SharePoint Admin via PnP.PowerShell (ClientId: $ClientId) e auditar compartilhamento externo")) {
        Connect-PnPOnline -Url $AdminUrl -ClientId $ClientId.Guid -Interactive -ErrorAction Stop
        $sessionConnected = $true

        $sites = Get-PnPTenantSite -IncludeOneDriveSites:$IncludeOneDriveSites -Detailed -ErrorAction Stop

        foreach ($site in $sites) {
            $sharingCapability = [string](Get-SafePropertyValue -InputObject $site -PropertyName 'SharingCapability' -DefaultValue 'Unknown')
            $externalRisk = switch ($sharingCapability) {
                'ExternalUserAndGuestSharing'  { 'High' }
                'ExternalUserSharingOnly'      { 'Medium' }
                'ExistingExternalUserSharingOnly' { 'Low' }
                'Disabled'                     { 'None' }
                default                        { 'Review' }
            }

            $results.Add([PSCustomObject]@{
                Title                          = [string](Get-SafePropertyValue -InputObject $site -PropertyName 'Title')
                Url                            = [string](Get-SafePropertyValue -InputObject $site -PropertyName 'Url')
                Template                       = [string](Get-SafePropertyValue -InputObject $site -PropertyName 'Template')
                Owner                          = [string](Get-SafePropertyValue -InputObject $site -PropertyName 'Owner')
                SharingCapability              = $sharingCapability
                ExternalSharingRisk            = $externalRisk
                DisableCompanyWideSharingLinks = [string](Get-SafePropertyValue -InputObject $site -PropertyName 'DisableCompanyWideSharingLinks')
                ConditionalAccessPolicy        = [string](Get-SafePropertyValue -InputObject $site -PropertyName 'ConditionalAccessPolicy')
                SensitivityLabel               = [string](Get-SafePropertyValue -InputObject $site -PropertyName 'SensitivityLabel')
                LockState                      = [string](Get-SafePropertyValue -InputObject $site -PropertyName 'LockState')
                GroupId                        = [string](Get-SafePropertyValue -InputObject $site -PropertyName 'GroupId')
                IsHubSite                      = [bool](Get-SafePropertyValue -InputObject $site -PropertyName 'IsHubSite' -DefaultValue $false)
                LastContentModifiedDate        = Get-SafePropertyValue -InputObject $site -PropertyName 'LastContentModifiedDate'
            })
        }

        if (-not [string]::IsNullOrWhiteSpace($outputDirectory) -and -not (Test-Path -LiteralPath $outputDirectory)) {
            if ($PSCmdlet.ShouldProcess($outputDirectory, 'Criar diretório de saída')) {
                [void](New-Item -Path $outputDirectory -ItemType Directory -Force)
            }
        }

        if ($PSCmdlet.ShouldProcess($resolvedOutputPath, "Exportar auditoria de $($results.Count) Site Collections")) {
            if ($extension -eq '.json') {
                $payload = [PSCustomObject]@{
                    GeneratedAtUtc       = (Get-Date).ToUniversalTime().ToString('o')
                    AdminUrl             = $AdminUrl
                    IncludeOneDriveSites = [bool]$IncludeOneDriveSites
                    TotalSites           = $results.Count
                    Sites                = $results
                }
                $payload | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $resolvedOutputPath -Encoding utf8
            }
            else {
                $results | Export-Csv -LiteralPath $resolvedOutputPath -NoTypeInformation -Encoding utf8
            }

            Write-Output "Auditoria SPO concluída. Total de sites analisados: $($results.Count). Arquivo: $resolvedOutputPath"
        }
    }
}
finally {
    if ($sessionConnected) {
        Disconnect-PnPOnline -ErrorAction SilentlyContinue
        Write-Verbose 'Sessão PnP.PowerShell encerrada com segurança.'
    }
}
