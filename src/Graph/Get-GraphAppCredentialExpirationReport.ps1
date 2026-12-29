#Requires -Version 7.0

<#
.SYNOPSIS
    Monitora o vencimento de client secrets e certificados em App Registrations do Entra ID.

.DESCRIPTION
    Conecta ao Microsoft Graph com permissao minima de leitura de aplicacoes (Application.Read.All),
    inspeciona metadados de credenciais (passwordCredentials e keyCredentials) de todas as App
    Registrations do tenant e reporta credenciais ja expiradas ou com vencimento dentro de
    DaysBeforeExpiration dias.

    Por seguranca (Zero-Leak), o script NUNCA coleta, processa ou exporta valores secretos, chaves
    privadas ou conteudo binario de certificados — apenas metadados publicos (displayName, keyId,
    endDateTime e dias restantes).

.PARAMETER TenantId
    Identificador GUID do tenant ou dominio verificado do Microsoft Entra ID (exemplo:
    00000000-0000-0000-0000-000000000000 ou contoso.onmicrosoft.com).

.PARAMETER DaysBeforeExpiration
    Janela em dias para sinalizar credenciais proximas do vencimento (intervalo valido: 1 a 365).
    Credenciais ja expiradas tambem sao incluidas no relatorio.

.PARAMETER OutputPath
    Caminho do arquivo JSON de saida ou diretorio de destino onde sera gravado o arquivo
    graph-app-credential-expiration-report.json.

.EXAMPLE
    .\Get-GraphAppCredentialExpirationReport.ps1 -TenantId '00000000-0000-0000-0000-000000000000' -DaysBeforeExpiration 60 -OutputPath './output/app-credentials-60d.json'

    Identifica client secrets e certificados expirados ou a expirar nos proximos 60 dias e exporta
    o relatorio JSON para ./output/app-credentials-60d.json.

.EXAMPLE
    .\Get-GraphAppCredentialExpirationReport.ps1 -TenantId '00000000-0000-0000-0000-000000000000' -DaysBeforeExpiration 30 -OutputPath './output/graph' -WhatIf

    Simula a verificacao de vencimento de credenciais para a janela de 30 dias sem gravar arquivos
    no disco.

.NOTES
    Autor: Elliveltho Barbosa
    Permissoes Graph minimas (Delegated): Application.Read.All
    Modulos obrigatorios: Microsoft.Graph.Authentication, Microsoft.Graph.Applications
    Politica Zero-Leak: Este script nunca expoe valores de secrets ou conteudo de certificados e
    nao contem credenciais, tokens, tenants ou dados reais.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true, HelpMessage = 'GUID do tenant ou dominio verificado do Entra ID.')]
    [ValidateNotNullOrEmpty()]
    [ValidatePattern('^(?i)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[a-z0-9-]+(\.[a-z0-9-]+)+)$')]
    [string]$TenantId,

    [Parameter(Mandatory = $true, HelpMessage = 'Janela em dias antes do vencimento (1 a 365).')]
    [ValidateRange(1, 365)]
    [int]$DaysBeforeExpiration,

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

function Get-ExpirationStatus {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$DaysRemaining
    )

    if ($DaysRemaining -lt 0) {
        return 'Expirado'
    }
    elseif ($DaysRemaining -le 15) {
        return 'Critico (<=15d)'
    }
    elseif ($DaysRemaining -le 30) {
        return 'Aviso (<=30d)'
    }
    else {
        return 'Em Janela de Renovacao'
    }
}

$requiredModules = @(
    'Microsoft.Graph.Authentication',
    'Microsoft.Graph.Applications'
)
$requiredScopes = @(
    'Application.Read.All'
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

    $selectProps = 'id,appId,displayName,signInAudience,passwordCredentials,keyCredentials'
    Write-Verbose 'Coletando App Registrations e metadados de credenciais...'
    $applications = @(Get-MgApplication -All -Property $selectProps -ErrorAction Stop)

    $nowUtc = (Get-Date).ToUniversalTime()
    $totalCredentialsScanned = 0
    $findings = @()

    foreach ($app in $applications) {
        $appObjectId = [string](Get-SafePropertyValue -InputObject $app -PropertyName 'Id' -DefaultValue '')
        $appId = [string](Get-SafePropertyValue -InputObject $app -PropertyName 'AppId' -DefaultValue '')
        $appDisplayName = [string](Get-SafePropertyValue -InputObject $app -PropertyName 'DisplayName' -DefaultValue '')
        $signInAudience = [string](Get-SafePropertyValue -InputObject $app -PropertyName 'SignInAudience' -DefaultValue '')

        $passwordCreds = @(Get-SafePropertyValue -InputObject $app -PropertyName 'PasswordCredentials' -DefaultValue @())
        foreach ($cred in $passwordCreds) {
            $totalCredentialsScanned++
            $endRaw = Get-SafePropertyValue -InputObject $cred -PropertyName 'EndDateTime'
            if ($null -eq $endRaw) { continue }

            $endUtc = ([datetime]$endRaw).ToUniversalTime()
            $daysRemaining = [int][Math]::Floor(($endUtc - $nowUtc).TotalDays)
            if ($daysRemaining -le $DaysBeforeExpiration) {
                $findings += [pscustomobject]@{
                    applicationObjectId    = $appObjectId
                    appId                  = $appId
                    applicationDisplayName = $appDisplayName
                    signInAudience         = $signInAudience
                    credentialType         = 'ClientSecret'
                    displayName            = [string](Get-SafePropertyValue -InputObject $cred -PropertyName 'DisplayName' -DefaultValue '')
                    keyId                  = [string](Get-SafePropertyValue -InputObject $cred -PropertyName 'KeyId' -DefaultValue '')
                    endDateTime            = $endUtc.ToString('o')
                    daysRemaining          = $daysRemaining
                    status                 = Get-ExpirationStatus -DaysRemaining $daysRemaining
                }
            }
        }

        $keyCreds = @(Get-SafePropertyValue -InputObject $app -PropertyName 'KeyCredentials' -DefaultValue @())
        foreach ($cert in $keyCreds) {
            $totalCredentialsScanned++
            $endRaw = Get-SafePropertyValue -InputObject $cert -PropertyName 'EndDateTime'
            if ($null -eq $endRaw) { continue }

            $endUtc = ([datetime]$endRaw).ToUniversalTime()
            $daysRemaining = [int][Math]::Floor(($endUtc - $nowUtc).TotalDays)
            if ($daysRemaining -le $DaysBeforeExpiration) {
                $findings += [pscustomobject]@{
                    applicationObjectId    = $appObjectId
                    appId                  = $appId
                    applicationDisplayName = $appDisplayName
                    signInAudience         = $signInAudience
                    credentialType         = 'Certificate'
                    displayName            = [string](Get-SafePropertyValue -InputObject $cert -PropertyName 'DisplayName' -DefaultValue '')
                    keyId                  = [string](Get-SafePropertyValue -InputObject $cert -PropertyName 'KeyId' -DefaultValue '')
                    endDateTime            = $endUtc.ToString('o')
                    daysRemaining          = $daysRemaining
                    status                 = Get-ExpirationStatus -DaysRemaining $daysRemaining
                }
            }
        }
    }

    $sortedFindings = @($findings | Sort-Object -Property daysRemaining, applicationDisplayName, credentialType)

    $summary = [pscustomobject]@{
        totalApplicationsScanned = $applications.Count
        totalCredentialsScanned  = $totalCredentialsScanned
        daysBeforeExpiration     = $DaysBeforeExpiration
        totalFlaggedCredentials  = $sortedFindings.Count
        expiredCount             = @($sortedFindings | Where-Object { $_.status -eq 'Expirado' }).Count
        critical15DaysCount      = @($sortedFindings | Where-Object { $_.status -eq 'Critico (<=15d)' }).Count
        warning30DaysCount       = @($sortedFindings | Where-Object { $_.status -eq 'Aviso (<=30d)' }).Count
        renewalWindowCount       = @($sortedFindings | Where-Object { $_.status -eq 'Em Janela de Renovacao' }).Count
        clientSecretsFlagged     = @($sortedFindings | Where-Object { $_.credentialType -eq 'ClientSecret' }).Count
        certificatesFlagged      = @($sortedFindings | Where-Object { $_.credentialType -eq 'Certificate' }).Count
    }

    $report = [pscustomobject]@{
        metadata    = [pscustomobject]@{
            reportName     = 'Graph App Registration Credential Expiration Report'
            tenantId       = $TenantId
            generatedAtUtc = $nowUtc.ToString('o')
            requiredScopes = $requiredScopes
            schemaVersion  = '1.0'
            securityNote   = 'Apenas metadados publicos sao exportados (displayName, keyId, endDateTime, daysRemaining). Nenhum valor secreto e coletado.'
        }
        summary     = $summary
        credentials = $sortedFindings
    }

    $jsonPath = Resolve-JsonOutputPath -PathInput $OutputPath -DefaultFileName 'graph-app-credential-expiration-report.json'
    $jsonContent = $report | ConvertTo-Json -Depth 10

    if ($PSCmdlet.ShouldProcess($jsonPath, 'Gravar relatorio JSON de expiracao de credenciais de App Registrations')) {
        $parentDir = Split-Path -Path $jsonPath -Parent
        if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -Path $parentDir)) {
            New-Item -Path $parentDir -ItemType Directory -Force | Out-Null
        }
        Set-Content -Path $jsonPath -Value $jsonContent -Encoding UTF8 -ErrorAction Stop
        Write-Verbose "Relatorio JSON gravado em '$jsonPath'."
    }

    Write-Output ([pscustomobject]@{
        tenantId                = $TenantId
        totalFlaggedCredentials = $summary.totalFlaggedCredentials
        expiredCount            = $summary.expiredCount
        jsonPath                = $jsonPath
    })
}
finally {
    if ($connectedByScript) {
        Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
        Write-Verbose 'Sessao Microsoft Graph desconectada pelo script.'
    }
}
