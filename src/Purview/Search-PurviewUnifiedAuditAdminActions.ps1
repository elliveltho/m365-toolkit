#Requires -Version 7.0

<#
.SYNOPSIS
    Consulta operações administrativas críticas no Unified Audit Log (Microsoft Purview) e exporta resultado em JSON estruturado.

.DESCRIPTION
    Conecta-se ao Exchange Online via ExchangeOnlineManagement em modo somente leitura e pesquisa o
    Unified Audit Log (Search-UnifiedAuditLog) utilizando paginação com SessionId e SessionCommand ReturnLargeSet
    para capturar operações administrativas sensíveis em Entra ID, Exchange Online, SharePoint Online e Purview.
    O campo AuditData é convertido de JSON e estruturado em um arquivo de saída padronizado para análise forense
    ou revisão de mudanças.

.PARAMETER UserPrincipalName
    UPN da conta administrativa (menor privilégio) utilizada para autenticar no Exchange Online.

.PARAMETER StartDate
    Data/hora inicial da janela de auditoria (preferencialmente UTC).

.PARAMETER EndDate
    Data/hora final da janela de auditoria (deve ser posterior a StartDate).

.PARAMETER OutputPath
    Caminho do arquivo JSON de saída onde os eventos estruturados serão gravados.

.PARAMETER Operations
    Lista opcional de nomes de operações específicas do Unified Audit Log. Quando omitida, utiliza um conjunto
    curado de operações administrativas críticas (roles, permissões, políticas de acesso, DLP, retenção e compartilhamento).

.EXAMPLE
    .\Search-PurviewUnifiedAuditAdminActions.ps1 `
        -UserPrincipalName 'admin@contoso.onmicrosoft.com' `
        -StartDate (Get-Date).AddDays(-7) `
        -EndDate (Get-Date) `
        -OutputPath '.\output\purview-ual-admin-actions.json'

    Consulta operações administrativas críticas dos últimos 7 dias e exporta JSON estruturado.

.EXAMPLE
    .\Search-PurviewUnifiedAuditAdminActions.ps1 `
        -UserPrincipalName 'admin@contoso.onmicrosoft.com' `
        -StartDate '2026-01-01T00:00:00Z' `
        -EndDate '2026-01-07T23:59:59Z' `
        -Operations @('Add member to role.', 'Add-MailboxPermission') `
        -OutputPath '.\output\purview-ual-specific.json' `
        -WhatIf

    Simula a pesquisa filtrando operações específicas sem conectar ao serviço nem gravar arquivos.

.NOTES
    Autor           : Elliveltho Barbosa
    Versão          : 1.0.0
    Requisitos      : PowerShell 7.0+, módulo ExchangeOnlineManagement (v3+)
    Menor Privilégio: Role "Audit Logs" ou "View-Only Audit Logs" (Microsoft Purview / Exchange Online) ou "Global Reader".
    Observação      : Auditoria estritamente read-only. Requer Unified Audit Log habilitado no tenant.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param (
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[^@\s]+@[^@\s]+\.[^@\s]+$')]
    [string]$UserPrincipalName,

    [Parameter(Mandatory = $true)]
    [datetime]$StartDate,

    [Parameter(Mandatory = $true)]
    [datetime]$EndDate,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath,

    [Parameter(Mandatory = $false)]
    [string[]]$Operations = @(
        'Add member to role.',
        'Remove member from role.',
        'Add conditional access policy.',
        'Update conditional access policy.',
        'Delete conditional access policy.',
        'Add-MailboxPermission',
        'Add-RecipientPermission',
        'Set-Mailbox',
        'New-InboxRule',
        'Set-InboxRule',
        'Set-DlpCompliancePolicy',
        'Remove-DlpCompliancePolicy',
        'Set-RetentionCompliancePolicy',
        'Remove-RetentionCompliancePolicy',
        'CompanySharingLinkCreated',
        'SharingSet'
    )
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

if ($EndDate -le $StartDate) {
    throw 'O parâmetro -EndDate deve ser posterior a -StartDate.'
}

Assert-RequiredModules -ModuleNames @('ExchangeOnlineManagement')

$resolvedOutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$outputDirectory = Split-Path -Path $resolvedOutputPath -Parent
$extension = [System.IO.Path]::GetExtension($resolvedOutputPath).ToLowerInvariant()

if ($extension -ne '.json') {
    throw "Este script exporta JSON estruturado. Informe um caminho com extensão '.json' em -OutputPath."
}

$sessionConnected = $false
$events = [System.Collections.Generic.List[object]]::new()

try {
    if ($PSCmdlet.ShouldProcess('Unified Audit Log (Microsoft Purview)', "Conectar como $UserPrincipalName e consultar operações administrativas de $($StartDate.ToString('u')) até $($EndDate.ToString('u'))")) {
        Connect-ExchangeOnline -UserPrincipalName $UserPrincipalName -ShowBanner:$false -ErrorAction Stop
        $sessionConnected = $true

        $searchSessionId = [guid]::NewGuid().ToString()
        $maxIterations = 20
        $iteration = 0

        do {
            $iteration++
            Write-Verbose "Executando lote $iteration de Search-UnifiedAuditLog (SessionId: $searchSessionId)..."

            $batch = @(Search-UnifiedAuditLog `
                -StartDate $StartDate `
                -EndDate $EndDate `
                -Operations $Operations `
                -SessionId $searchSessionId `
                -SessionCommand ReturnLargeSet `
                -ResultSize 5000 `
                -ErrorAction Stop)

            if ($batch.Count -eq 0) {
                break
            }

            foreach ($record in $batch) {
                $parsedAuditData = $null
                $workload = $null
                $clientIp = $null
                $resultStatus = $null

                if (-not [string]::IsNullOrWhiteSpace($record.AuditData)) {
                    try {
                        $parsedAuditData = $record.AuditData | ConvertFrom-Json -ErrorAction Stop
                        if ($null -ne $parsedAuditData.PSObject.Properties['Workload']) {
                            $workload = [string]$parsedAuditData.Workload
                        }
                        if ($null -ne $parsedAuditData.PSObject.Properties['ClientIP']) {
                            $clientIp = [string]$parsedAuditData.ClientIP
                        }
                        elseif ($null -ne $parsedAuditData.PSObject.Properties['ClientIPAddress']) {
                            $clientIp = [string]$parsedAuditData.ClientIPAddress
                        }
                        if ($null -ne $parsedAuditData.PSObject.Properties['ResultStatus']) {
                            $resultStatus = [string]$parsedAuditData.ResultStatus
                        }
                    }
                    catch {
                        Write-Warning "Falha ao converter AuditData do evento $($record.Identity): $($_.Exception.Message)"
                    }
                }

                $events.Add([PSCustomObject]@{
                    Identity     = [string]$record.Identity
                    CreationDate = $record.CreationDate
                    Operations   = [string]$record.Operations
                    RecordType   = [string]$record.RecordType
                    UserIds      = [string]$record.UserIds
                    Workload     = $workload
                    ClientIP     = $clientIp
                    ResultStatus = $resultStatus
                    AuditData    = $parsedAuditData
                })
            }

            $expectedCount = if ($batch[0].PSObject.Properties['ResultCount']) {
                [int]$batch[0].ResultCount
            }
            else {
                $events.Count
            }

            Write-Verbose "Eventos acumulados: $($events.Count) / $expectedCount."
        } while ($events.Count -lt $expectedCount -and $iteration -lt $maxIterations)

        if (-not [string]::IsNullOrWhiteSpace($outputDirectory) -and -not (Test-Path -LiteralPath $outputDirectory)) {
            if ($PSCmdlet.ShouldProcess($outputDirectory, 'Criar diretório de saída')) {
                [void](New-Item -Path $outputDirectory -ItemType Directory -Force)
            }
        }

        if ($PSCmdlet.ShouldProcess($resolvedOutputPath, "Exportar $($events.Count) eventos administrativos em JSON")) {
            $payload = [PSCustomObject]@{
                GeneratedAtUtc    = (Get-Date).ToUniversalTime().ToString('o')
                StartDate         = $StartDate.ToUniversalTime().ToString('o')
                EndDate           = $EndDate.ToUniversalTime().ToString('o')
                QueriedOperations = $Operations
                TotalEvents       = $events.Count
                Events            = $events
            }

            $payload | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $resolvedOutputPath -Encoding utf8
            Write-Output "Consulta ao Unified Audit Log concluída. Total de eventos: $($events.Count). Arquivo: $resolvedOutputPath"
        }
    }
}
finally {
    if ($sessionConnected) {
        Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue
        Write-Verbose 'Sessão Exchange Online encerrada com segurança.'
    }
}
