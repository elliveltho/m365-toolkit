#Requires -Version 7.0

<#
.SYNOPSIS
    Exporta permissões delegadas (FullAccess, SendAs e SendOnBehalf) de Shared Mailboxes no Exchange Online.

.DESCRIPTION
    Conecta-se ao Exchange Online em modo somente leitura via ExchangeOnlineManagement, enumera todas as
    caixas compartilhadas (SharedMailbox) e consolida as permissões efetivas de FullAccess, SendAs e
    SendOnBehalf. Entradas de sistema como 'NT AUTHORITY\SELF' e SIDs 'S-1-5-*' são automaticamente excluídas
    para produzir um relatório limpo e acionável para revisões periódicas de acesso.

.PARAMETER UserPrincipalName
    UPN da conta administrativa (menor privilégio) utilizada para autenticar no Exchange Online.

.PARAMETER OutputPath
    Caminho do arquivo de saída (.csv ou .json) onde o inventário de permissões será exportado.

.EXAMPLE
    .\Export-ExoSharedMailboxPermissions.ps1 `
        -UserPrincipalName 'admin@contoso.onmicrosoft.com' `
        -OutputPath '.\output\exo-shared-mailbox-permissions.csv'

    Coleta FullAccess, SendAs e SendOnBehalf de todas as Shared Mailboxes e exporta em CSV UTF-8.

.EXAMPLE
    .\Export-ExoSharedMailboxPermissions.ps1 `
        -UserPrincipalName 'admin@contoso.onmicrosoft.com' `
        -OutputPath '.\output\exo-shared-mailbox-permissions.json' `
        -WhatIf

    Simula a coleta e exportação em JSON sem estabelecer conexão remota nem gravar arquivos em disco.

.NOTES
    Autor           : Elliveltho Barbosa
    Versão          : 1.0.0
    Requisitos      : PowerShell 7.0+, módulo ExchangeOnlineManagement (v3+)
    Menor Privilégio: Role RBAC "Global Reader" ou "View-Only Recipients" no Exchange Online.
    Observação      : Auditoria estritamente read-only; exclui NT AUTHORITY\SELF e SIDs S-1-5-*.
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

function Test-ExcludedPrincipal {
    param (
        [AllowNull()]
        [string]$Identity
    )

    if ([string]::IsNullOrWhiteSpace($Identity)) {
        return $true
    }

    $normalized = $Identity.Trim()
    if ($normalized -ieq 'NT AUTHORITY\SELF') {
        return $true
    }

    if ($normalized -match '^S-1-5-') {
        return $true
    }

    return $false
}

Assert-RequiredModules -ModuleNames @('ExchangeOnlineManagement')

$resolvedOutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$outputDirectory = Split-Path -Path $resolvedOutputPath -Parent
$extension = [System.IO.Path]::GetExtension($resolvedOutputPath).ToLowerInvariant()

if ($extension -notin @('.csv', '.json')) {
    throw "Extensão de saída não suportada ('$extension'). Utilize '.csv' ou '.json'."
}

$sessionConnected = $false
$results = [System.Collections.Generic.List[object]]::new()

try {
    if ($PSCmdlet.ShouldProcess('Exchange Online', "Conectar sessão read-only como $UserPrincipalName e coletar permissões de Shared Mailboxes")) {
        Connect-ExchangeOnline -UserPrincipalName $UserPrincipalName -ShowBanner:$false -ErrorAction Stop
        $sessionConnected = $true

        $sharedMailboxes = Get-EXOMailbox -RecipientTypeDetails SharedMailbox -ResultSize Unlimited -Properties @(
            'PrimarySmtpAddress',
            'DisplayName',
            'GrantSendOnBehalfTo'
        ) -ErrorAction Stop

        foreach ($mailbox in $sharedMailboxes) {
            $mailboxSmtp = [string]$mailbox.PrimarySmtpAddress
            $mailboxDisplay = [string]$mailbox.DisplayName

            # 1) FullAccess
            $fullAccessEntries = Get-EXOMailboxPermission -Identity $mailboxSmtp -ErrorAction Stop |
                Where-Object {
                    $_.AccessRights -contains 'FullAccess' -and
                    -not $_.Deny -and
                    -not (Test-ExcludedPrincipal -Identity ([string]$_.User))
                }

            foreach ($entry in $fullAccessEntries) {
                $results.Add([PSCustomObject]@{
                    MailboxDisplayName = $mailboxDisplay
                    MailboxSmtpAddress = $mailboxSmtp
                    PermissionType     = 'FullAccess'
                    Trustee            = [string]$entry.User
                    AccessRights       = ($entry.AccessRights -join '; ')
                    IsInherited        = [bool]$entry.IsInherited
                })
            }

            # 2) SendAs
            $sendAsEntries = Get-EXORecipientPermission -Identity $mailboxSmtp -ErrorAction Stop |
                Where-Object {
                    $_.AccessRights -contains 'SendAs' -and
                    -not (Test-ExcludedPrincipal -Identity ([string]$_.Trustee))
                }

            foreach ($entry in $sendAsEntries) {
                $results.Add([PSCustomObject]@{
                    MailboxDisplayName = $mailboxDisplay
                    MailboxSmtpAddress = $mailboxSmtp
                    PermissionType     = 'SendAs'
                    Trustee            = [string]$entry.Trustee
                    AccessRights       = ($entry.AccessRights -join '; ')
                    IsInherited        = [bool]$entry.IsInherited
                })
            }

            # 3) SendOnBehalf
            if ($null -ne $mailbox.GrantSendOnBehalfTo) {
                foreach ($delegate in @($mailbox.GrantSendOnBehalfTo)) {
                    $delegateId = [string]$delegate
                    if (Test-ExcludedPrincipal -Identity $delegateId) {
                        continue
                    }

                    $results.Add([PSCustomObject]@{
                        MailboxDisplayName = $mailboxDisplay
                        MailboxSmtpAddress = $mailboxSmtp
                        PermissionType     = 'SendOnBehalf'
                        Trustee            = $delegateId
                        AccessRights       = 'SendOnBehalf'
                        IsInherited        = $false
                    })
                }
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($outputDirectory) -and -not (Test-Path -LiteralPath $outputDirectory)) {
            if ($PSCmdlet.ShouldProcess($outputDirectory, 'Criar diretório de saída')) {
                [void](New-Item -Path $outputDirectory -ItemType Directory -Force)
            }
        }

        if ($PSCmdlet.ShouldProcess($resolvedOutputPath, "Exportar $($results.Count) registros de permissão")) {
            if ($extension -eq '.json') {
                $payload = [PSCustomObject]@{
                    GeneratedAtUtc   = (Get-Date).ToUniversalTime().ToString('o')
                    TotalPermissions = $results.Count
                    Permissions      = $results
                }
                $payload | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $resolvedOutputPath -Encoding utf8
            }
            else {
                $results | Export-Csv -LiteralPath $resolvedOutputPath -NoTypeInformation -Encoding utf8
            }

            Write-Output "Exportação concluída. Total de delegações registradas: $($results.Count). Arquivo: $resolvedOutputPath"
        }
    }
}
finally {
    if ($sessionConnected) {
        Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue
        Write-Verbose 'Sessão Exchange Online encerrada com segurança.'
    }
}
