#Requires -Version 7.0

<#
.SYNOPSIS
    Audita configurações de encaminhamento de e-mail e regras de caixa de entrada com redirecionamento externo no Exchange Online.

.DESCRIPTION
    Conecta-se ao Exchange Online via ExchangeOnlineManagement em modo somente leitura, identifica os domínios
    aceitos do tenant e inspeciona todas as caixas de correio em busca de:
      - ForwardingSmtpAddress (encaminhamento SMTP externo ou interno)
      - ForwardingAddress (encaminhamento para destinatário no diretório)
      - Regras de caixa de entrada (Inbox Rules) com ForwardTo, ForwardAsAttachmentTo ou RedirectTo

    O script classifica se o destino pertence a um domínio externo ao tenant (com base em Get-AcceptedDomain)
    e exporta os achados em CSV (UTF-8) ou JSON conforme a extensão informada em -OutputPath.
    Toda operação de conexão e gravação respeita -WhatIf e -Confirm.

.PARAMETER UserPrincipalName
    UPN da conta administrativa (menor privilégio) utilizada para autenticar no Exchange Online.

.PARAMETER OutputPath
    Caminho do arquivo de saída (.csv ou .json) onde o relatório de auditoria será salvo.

.PARAMETER OnlyExternal
    Quando especificado, inclui no relatório apenas encaminhamentos e regras que apontem para domínios externos
    aos domínios aceitos do tenant.

.EXAMPLE
    .\Get-ExoMailboxForwardingAudit.ps1 `
        -UserPrincipalName 'admin@contoso.onmicrosoft.com' `
        -OutputPath '.\output\exo-forwarding-audit.csv'

    Executa a auditoria completa de encaminhamentos e regras em todas as caixas de correio e exporta para CSV.

.EXAMPLE
    .\Get-ExoMailboxForwardingAudit.ps1 `
        -UserPrincipalName 'admin@contoso.onmicrosoft.com' `
        -OutputPath '.\output\exo-forwarding-external.json' `
        -OnlyExternal `
        -WhatIf

    Simula a execução filtrando apenas redirecionamentos externos e saída em JSON, sem conectar ou gravar arquivos.

.NOTES
    Autor           : Elliveltho Barbosa
    Versão          : 1.0.0
    Requisitos      : PowerShell 7.0+, módulo ExchangeOnlineManagement (v3+)
    Menor Privilégio: Role RBAC "Global Reader" ou "Security Reader" ou "View-Only Recipients" no Exchange Online.
    Observação      : Nenhum dado do tenant é modificado (auditoria estritamente read-only).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param (
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[^@\s]+@[^@\s]+\.[^@\s]+$')]
    [string]$UserPrincipalName,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath,

    [Parameter(Mandatory = $false)]
    [switch]$OnlyExternal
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

function Get-EmailDomain {
    param (
        [AllowNull()]
        [string]$Address
    )

    if ([string]::IsNullOrWhiteSpace($Address)) {
        return $null
    }

    $cleaned = $Address -replace '^(?i)smtp:', ''
    if ($cleaned -match '@([^>\s\]]+)') {
        return $Matches[1].ToLowerInvariant()
    }

    return $null
}

function ConvertTo-RecipientList {
    param (
        [AllowNull()]
        [object]$Recipients
    )

    if ($null -eq $Recipients) {
        return @()
    }

    $items = @()
    foreach ($entry in @($Recipients)) {
        $raw = $entry.ToString()
        if ([string]::IsNullOrWhiteSpace($raw)) {
            continue
        }

        $items += $raw
    }

    return $items
}

function Test-ExternalTarget {
    param (
        [Parameter(Mandatory = $true)]
        [string]$Target,

        [Parameter(Mandatory = $true)]
        [System.Collections.Generic.HashSet[string]]$AcceptedDomains
    )

    $domain = Get-EmailDomain -Address $Target
    if ([string]::IsNullOrWhiteSpace($domain)) {
        return $false
    }

    return -not $AcceptedDomains.Contains($domain)
}

Assert-RequiredModules -ModuleNames @('ExchangeOnlineManagement')

$resolvedOutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$outputDirectory = Split-Path -Path $resolvedOutputPath -Parent
$extension = [System.IO.Path]::GetExtension($resolvedOutputPath).ToLowerInvariant()

if ($extension -notin @('.csv', '.json')) {
    throw "Extensão de saída não suportada ('$extension'). Utilize '.csv' ou '.json'."
}

$sessionConnected = $false
$findings = [System.Collections.Generic.List[object]]::new()

try {
    if ($PSCmdlet.ShouldProcess('Exchange Online', "Conectar sessão read-only como $UserPrincipalName e auditar encaminhamentos")) {
        Connect-ExchangeOnline -UserPrincipalName $UserPrincipalName -ShowBanner:$false -ErrorAction Stop
        $sessionConnected = $true

        Write-Verbose 'Coletando domínios aceitos do tenant...'
        $acceptedDomainSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $acceptedDomains = Get-AcceptedDomain -ErrorAction Stop
        foreach ($acceptedDomain in $acceptedDomains) {
            if (-not [string]::IsNullOrWhiteSpace($acceptedDomain.DomainName)) {
                [void]$acceptedDomainSet.Add($acceptedDomain.DomainName.ToLowerInvariant())
            }
        }

        Write-Verbose "Total de domínios aceitos carregados: $($acceptedDomainSet.Count)."

        $mailboxes = Get-EXOMailbox -ResultSize Unlimited -Properties @(
            'PrimarySmtpAddress',
            'RecipientTypeDetails',
            'ForwardingSmtpAddress',
            'ForwardingAddress',
            'DeliverToMailboxAndForward'
        ) -ErrorAction Stop

        foreach ($mailbox in $mailboxes) {
            $primarySmtp = [string]$mailbox.PrimarySmtpAddress

            # 1) ForwardingSmtpAddress
            if (-not [string]::IsNullOrWhiteSpace($mailbox.ForwardingSmtpAddress)) {
                $targetSmtp = [string]$mailbox.ForwardingSmtpAddress
                $isExternal = Test-ExternalTarget -Target $targetSmtp -AcceptedDomains $acceptedDomainSet

                if (-not $OnlyExternal -or $isExternal) {
                    $findings.Add([PSCustomObject]@{
                        Mailbox                    = $primarySmtp
                        RecipientTypeDetails       = [string]$mailbox.RecipientTypeDetails
                        FindingType                = 'ForwardingSmtpAddress'
                        RuleName                   = $null
                        RuleEnabled                = $null
                        Target                     = $targetSmtp
                        IsExternal                 = $isExternal
                        DeliverToMailboxAndForward = [bool]$mailbox.DeliverToMailboxAndForward
                        RiskLevel                  = if ($isExternal) { 'High' } else { 'Low' }
                    })
                }
            }

            # 2) ForwardingAddress (objeto de diretório)
            if (-not [string]::IsNullOrWhiteSpace($mailbox.ForwardingAddress)) {
                $targetAddress = [string]$mailbox.ForwardingAddress
                $isExternal = Test-ExternalTarget -Target $targetAddress -AcceptedDomains $acceptedDomainSet

                if (-not $OnlyExternal -or $isExternal) {
                    $findings.Add([PSCustomObject]@{
                        Mailbox                    = $primarySmtp
                        RecipientTypeDetails       = [string]$mailbox.RecipientTypeDetails
                        FindingType                = 'ForwardingAddress'
                        RuleName                   = $null
                        RuleEnabled                = $null
                        Target                     = $targetAddress
                        IsExternal                 = $isExternal
                        DeliverToMailboxAndForward = [bool]$mailbox.DeliverToMailboxAndForward
                        RiskLevel                  = if ($isExternal) { 'High' } else { 'Medium' }
                    })
                }
            }

            # 3) Inbox Rules com ForwardTo, ForwardAsAttachmentTo ou RedirectTo
            try {
                $inboxRules = Get-InboxRule -Mailbox $primarySmtp -IncludeHidden -ErrorAction Stop
            }
            catch {
                Write-Warning "Não foi possível ler regras da caixa '$primarySmtp': $($_.Exception.Message)"
                continue
            }

            foreach ($rule in $inboxRules) {
                $ruleActions = [ordered]@{
                    ForwardTo             = ConvertTo-RecipientList -Recipients $rule.ForwardTo
                    ForwardAsAttachmentTo = ConvertTo-RecipientList -Recipients $rule.ForwardAsAttachmentTo
                    RedirectTo            = ConvertTo-RecipientList -Recipients $rule.RedirectTo
                }

                foreach ($actionName in $ruleActions.Keys) {
                    foreach ($target in $ruleActions[$actionName]) {
                        $isExternal = Test-ExternalTarget -Target $target -AcceptedDomains $acceptedDomainSet
                        if ($OnlyExternal -and -not $isExternal) {
                            continue
                        }

                        $riskLevel = if ($isExternal -and $rule.Enabled) {
                            'High'
                        }
                        elseif ($isExternal) {
                            'Medium'
                        }
                        else {
                            'Low'
                        }

                        $findings.Add([PSCustomObject]@{
                            Mailbox                    = $primarySmtp
                            RecipientTypeDetails       = [string]$mailbox.RecipientTypeDetails
                            FindingType                = "InboxRule:$actionName"
                            RuleName                   = [string]$rule.Name
                            RuleEnabled                = [bool]$rule.Enabled
                            Target                     = $target
                            IsExternal                 = $isExternal
                            DeliverToMailboxAndForward = $null
                            RiskLevel                  = $riskLevel
                        })
                    }
                }
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($outputDirectory) -and -not (Test-Path -LiteralPath $outputDirectory)) {
            if ($PSCmdlet.ShouldProcess($outputDirectory, 'Criar diretório de saída')) {
                [void](New-Item -Path $outputDirectory -ItemType Directory -Force)
            }
        }

        if ($PSCmdlet.ShouldProcess($resolvedOutputPath, "Exportar $($findings.Count) registros de auditoria")) {
            if ($extension -eq '.json') {
                $payload = [PSCustomObject]@{
                    GeneratedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
                    OnlyExternal   = [bool]$OnlyExternal
                    TotalFindings  = $findings.Count
                    Findings       = $findings
                }
                $payload | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $resolvedOutputPath -Encoding utf8
            }
            else {
                $findings | Export-Csv -LiteralPath $resolvedOutputPath -NoTypeInformation -Encoding utf8
            }

            Write-Output "Auditoria concluída. Total de achados: $($findings.Count). Arquivo gerado em: $resolvedOutputPath"
        }
    }
}
finally {
    if ($sessionConnected) {
        Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue
        Write-Verbose 'Sessão Exchange Online encerrada com segurança.'
    }
}
