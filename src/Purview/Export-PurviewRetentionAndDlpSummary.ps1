#Requires -Version 7.0

<#
.SYNOPSIS
    Exporta um resumo executivo das políticas de DLP e de Retenção configuradas no Microsoft Purview.

.DESCRIPTION
    Conecta-se ao endpoint de Security & Compliance PowerShell via Connect-IPPSSession (módulo ExchangeOnlineManagement)
    em modo somente leitura. Documenta as políticas de Data Loss Prevention (Get-DlpCompliancePolicy), incluindo
    seu modo de execução (Enable, TestWithNotifications, TestWithoutNotifications, Disable etc.), e as políticas
    de retenção (Get-RetentionCompliancePolicy), incluindo workloads abrangidos e status de distribuição.

.PARAMETER UserPrincipalName
    UPN da conta administrativa (menor privilégio) utilizada para autenticar no Microsoft Purview.

.PARAMETER OutputPath
    Caminho do arquivo de saída (.json ou .csv) onde o resumo consolidado será exportado.

.EXAMPLE
    .\Export-PurviewRetentionAndDlpSummary.ps1 `
        -UserPrincipalName 'admin@contoso.onmicrosoft.com' `
        -OutputPath '.\output\purview-policies-summary.json'

    Coleta políticas DLP e de retenção e grava o resumo estruturado em JSON UTF-8.

.EXAMPLE
    .\Export-PurviewRetentionAndDlpSummary.ps1 `
        -UserPrincipalName 'admin@contoso.onmicrosoft.com' `
        -OutputPath '.\output\purview-policies-summary.csv' `
        -WhatIf

    Simula a coleta e exportação consolidada em CSV sem estabelecer conexão remota nem gravar arquivos.

.NOTES
    Autor           : Elliveltho Barbosa
    Versão          : 1.0.0
    Requisitos      : PowerShell 7.0+, módulo ExchangeOnlineManagement (v3+) com Connect-IPPSSession
    Menor Privilégio: Role "Compliance Administrator" ou "Security Reader" / "Global Reader" (acesso de leitura em Purview).
    Observação      : Execução estritamente read-only; nenhuma política é alterada.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param (
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[^@\s]+@[^@\s]+\.[^@\s]+$')]
    [string]$UserPrincipalName,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath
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

function Format-LocationList {
    param (
        [AllowNull()]
        [object]$LocationValue
    )

    if ($null -eq $LocationValue) {
        return $null
    }

    return (@($LocationValue) | ForEach-Object { $_.ToString() }) -join '; '
}

Assert-RequiredModules -ModuleNames @('ExchangeOnlineManagement')

$resolvedOutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$outputDirectory = Split-Path -Path $resolvedOutputPath -Parent
$extension = [System.IO.Path]::GetExtension($resolvedOutputPath).ToLowerInvariant()

if ($extension -notin @('.json', '.csv')) {
    throw "Extensão de saída não suportada ('$extension'). Utilize '.json' ou '.csv'."
}

$sessionConnected = $false
$dlpSummary = [System.Collections.Generic.List[object]]::new()
$retentionSummary = [System.Collections.Generic.List[object]]::new()

try {
    if ($PSCmdlet.ShouldProcess('Microsoft Purview (IPPS)', "Conectar via Connect-IPPSSession como $UserPrincipalName e coletar políticas DLP e Retenção")) {
        Connect-IPPSSession -UserPrincipalName $UserPrincipalName -ShowBanner:$false -ErrorAction Stop
        $sessionConnected = $true

        Write-Verbose 'Consultando políticas DLP (Get-DlpCompliancePolicy)...'
        $dlpPolicies = Get-DlpCompliancePolicy -ErrorAction Stop
        foreach ($policy in $dlpPolicies) {
            $dlpSummary.Add([PSCustomObject]@{
                PolicyType         = 'DLP'
                Name               = [string](Get-SafePropertyValue -InputObject $policy -PropertyName 'Name')
                Mode               = [string](Get-SafePropertyValue -InputObject $policy -PropertyName 'Mode')
                Enabled            = [bool](Get-SafePropertyValue -InputObject $policy -PropertyName 'Enabled' -DefaultValue $false)
                Workload           = Format-LocationList -LocationValue (Get-SafePropertyValue -InputObject $policy -PropertyName 'Workload')
                DistributionStatus = [string](Get-SafePropertyValue -InputObject $policy -PropertyName 'DistributionStatus')
                Priority           = Get-SafePropertyValue -InputObject $policy -PropertyName 'Priority'
                ExchangeLocation   = Format-LocationList -LocationValue (Get-SafePropertyValue -InputObject $policy -PropertyName 'ExchangeLocation')
                SharePointLocation = Format-LocationList -LocationValue (Get-SafePropertyValue -InputObject $policy -PropertyName 'SharePointLocation')
                OneDriveLocation   = Format-LocationList -LocationValue (Get-SafePropertyValue -InputObject $policy -PropertyName 'OneDriveLocation')
                TeamsLocation      = Format-LocationList -LocationValue (Get-SafePropertyValue -InputObject $policy -PropertyName 'TeamsLocation')
                WhenCreatedUTC     = Get-SafePropertyValue -InputObject $policy -PropertyName 'WhenCreatedUTC'
                WhenChangedUTC     = Get-SafePropertyValue -InputObject $policy -PropertyName 'WhenChangedUTC'
                Comment            = [string](Get-SafePropertyValue -InputObject $policy -PropertyName 'Comment')
            })
        }

        Write-Verbose 'Consultando políticas de Retenção (Get-RetentionCompliancePolicy)...'
        $retentionPolicies = Get-RetentionCompliancePolicy -ErrorAction Stop
        foreach ($policy in $retentionPolicies) {
            $retentionSummary.Add([PSCustomObject]@{
                PolicyType           = 'Retention'
                Name                 = [string](Get-SafePropertyValue -InputObject $policy -PropertyName 'Name')
                Mode                 = [string](Get-SafePropertyValue -InputObject $policy -PropertyName 'Mode')
                Enabled              = [bool](Get-SafePropertyValue -InputObject $policy -PropertyName 'Enabled' -DefaultValue $false)
                Workload             = Format-LocationList -LocationValue (Get-SafePropertyValue -InputObject $policy -PropertyName 'Workload')
                DistributionStatus   = [string](Get-SafePropertyValue -InputObject $policy -PropertyName 'DistributionStatus')
                ExchangeLocation     = Format-LocationList -LocationValue (Get-SafePropertyValue -InputObject $policy -PropertyName 'ExchangeLocation')
                SharePointLocation   = Format-LocationList -LocationValue (Get-SafePropertyValue -InputObject $policy -PropertyName 'SharePointLocation')
                OneDriveLocation     = Format-LocationList -LocationValue (Get-SafePropertyValue -InputObject $policy -PropertyName 'OneDriveLocation')
                TeamsChannelLocation = Format-LocationList -LocationValue (Get-SafePropertyValue -InputObject $policy -PropertyName 'TeamsChannelLocation')
                TeamsChatLocation    = Format-LocationList -LocationValue (Get-SafePropertyValue -InputObject $policy -PropertyName 'TeamsChatLocation')
                WhenCreatedUTC       = Get-SafePropertyValue -InputObject $policy -PropertyName 'WhenCreatedUTC'
                WhenChangedUTC       = Get-SafePropertyValue -InputObject $policy -PropertyName 'WhenChangedUTC'
                Comment              = [string](Get-SafePropertyValue -InputObject $policy -PropertyName 'Comment')
            })
        }

        if (-not [string]::IsNullOrWhiteSpace($outputDirectory) -and -not (Test-Path -LiteralPath $outputDirectory)) {
            if ($PSCmdlet.ShouldProcess($outputDirectory, 'Criar diretório de saída')) {
                [void](New-Item -Path $outputDirectory -ItemType Directory -Force)
            }
        }

        if ($PSCmdlet.ShouldProcess($resolvedOutputPath, "Exportar $($dlpSummary.Count) políticas DLP e $($retentionSummary.Count) políticas de retenção")) {
            if ($extension -eq '.json') {
                $payload = [PSCustomObject]@{
                    GeneratedAtUtc        = (Get-Date).ToUniversalTime().ToString('o')
                    TotalDlpPolicies      = $dlpSummary.Count
                    TotalRetentionPolicies = $retentionSummary.Count
                    DlpPolicies           = $dlpSummary
                    RetentionPolicies     = $retentionSummary
                }
                $payload | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $resolvedOutputPath -Encoding utf8
            }
            else {
                $combined = [System.Collections.Generic.List[object]]::new()
                foreach ($item in $dlpSummary) {
                    $combined.Add([PSCustomObject]@{
                        PolicyType         = $item.PolicyType
                        Name               = $item.Name
                        Mode               = $item.Mode
                        Enabled            = $item.Enabled
                        Workload           = $item.Workload
                        DistributionStatus = $item.DistributionStatus
                        ExchangeLocation   = $item.ExchangeLocation
                        SharePointLocation = $item.SharePointLocation
                        OneDriveLocation   = $item.OneDriveLocation
                        TeamsLocation      = $item.TeamsLocation
                        WhenCreatedUTC     = $item.WhenCreatedUTC
                        WhenChangedUTC     = $item.WhenChangedUTC
                        Comment            = $item.Comment
                    })
                }
                foreach ($item in $retentionSummary) {
                    $combined.Add([PSCustomObject]@{
                        PolicyType         = $item.PolicyType
                        Name               = $item.Name
                        Mode               = $item.Mode
                        Enabled            = $item.Enabled
                        Workload           = $item.Workload
                        DistributionStatus = $item.DistributionStatus
                        ExchangeLocation   = $item.ExchangeLocation
                        SharePointLocation = $item.SharePointLocation
                        OneDriveLocation   = $item.OneDriveLocation
                        TeamsLocation      = (@($item.TeamsChannelLocation, $item.TeamsChatLocation) | Where-Object { $_ }) -join ' | '
                        WhenCreatedUTC     = $item.WhenCreatedUTC
                        WhenChangedUTC     = $item.WhenChangedUTC
                        Comment            = $item.Comment
                    })
                }

                $combined | Export-Csv -LiteralPath $resolvedOutputPath -NoTypeInformation -Encoding utf8
            }

            Write-Output "Resumo Purview concluído. DLP: $($dlpSummary.Count) | Retenção: $($retentionSummary.Count). Arquivo: $resolvedOutputPath"
        }
    }
}
finally {
    if ($sessionConnected) {
        Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue
        Write-Verbose 'Sessão IPPS (Microsoft Purview) encerrada com segurança.'
    }
}
