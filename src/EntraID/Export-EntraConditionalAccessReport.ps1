#Requires -Version 7.0

<#
.SYNOPSIS
    Exporta o inventario de politicas de Acesso Condicional do Microsoft Entra ID em JSON e HTML local.

.DESCRIPTION
    Conecta ao Microsoft Graph utilizando permissoes minimas de leitura, coleta todas as politicas de
    Acesso Condicional do tenant especificado, resolve identificadores de diretorio (usuarios, grupos e
    funcoes) quando possivel e gera um relatorio estruturado em JSON acompanhado de um resumo executivo
    em HTML local (sem dependencias externas e com sanitizacao via System.Net.WebUtility::HtmlEncode).

    O script suporta -WhatIf para simular a gravacao dos arquivos de saida sem modificar o disco e
    encerra automaticamente a sessao do Microsoft Graph apenas quando a conexao tiver sido aberta por
    ele mesmo.

.PARAMETER TenantId
    Identificador GUID do tenant ou dominio verificado do Microsoft Entra ID (exemplo:
    00000000-0000-0000-0000-000000000000 ou contoso.onmicrosoft.com).

.PARAMETER OutputPath
    Caminho do arquivo de saida (.json ou .html) ou diretorio de destino onde serao gerados os
    arquivos entra-conditional-access-report.json e entra-conditional-access-report.html.

.EXAMPLE
    .\Export-EntraConditionalAccessReport.ps1 -TenantId '00000000-0000-0000-0000-000000000000' -OutputPath './output/ca-report.json'

    Coleta todas as politicas de Acesso Condicional do tenant informado e grava o relatorio JSON em
    ./output/ca-report.json e o resumo HTML em ./output/ca-report.html.

.EXAMPLE
    .\Export-EntraConditionalAccessReport.ps1 -TenantId '00000000-0000-0000-0000-000000000000' -OutputPath './output/entra' -WhatIf

    Executa a coleta e exibe os arquivos que seriam gravados no diretorio ./output/entra sem criar
    pastas ou gravar arquivos no disco.

.NOTES
    Autor: Elliveltho Barbosa
    Permissoes Graph minimas (Delegated): Policy.Read.All, Directory.Read.All
    Modulos obrigatorios: Microsoft.Graph.Authentication, Microsoft.Graph.Identity.SignIns
    Politica Zero-Leak: Este script nao armazena credenciais, tokens, tenants ou dados reais.
    Utilize apenas placeholders oficiais em exemplos, testes e documentacao.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true, HelpMessage = 'GUID do tenant ou dominio verificado do Entra ID.')]
    [ValidateNotNullOrEmpty()]
    [ValidatePattern('^(?i)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[a-z0-9-]+(\.[a-z0-9-]+)+)$')]
    [string]$TenantId,

    [Parameter(Mandatory = $true, HelpMessage = 'Caminho de arquivo (.json/.html) ou diretorio de saida.')]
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

function Resolve-DirectoryObjectNames {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$Ids
    )

    $resolved = @{}
    $guidPattern = '^(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    $uniqueGuids = @(
        $Ids |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and ($_ -match $guidPattern) } |
        Select-Object -Unique
    )

    if ($uniqueGuids.Count -eq 0) {
        return $resolved
    }

    $batchSize = 1000
    for ($i = 0; $i -lt $uniqueGuids.Count; $i += $batchSize) {
        $endIndex = [Math]::Min($i + $batchSize - 1, $uniqueGuids.Count - 1)
        $chunk = @($uniqueGuids[$i..$endIndex])
        $body = @{
            ids = $chunk
        } | ConvertTo-Json -Depth 4

        try {
            $response = Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/directoryObjects/getByIds' -Body $body -ContentType 'application/json' -ErrorAction Stop
            $items = @(Get-SafePropertyValue -InputObject $response -PropertyName 'value' -DefaultValue @())
            foreach ($item in $items) {
                $objId = [string](Get-SafePropertyValue -InputObject $item -PropertyName 'id' -DefaultValue '')
                $displayName = [string](Get-SafePropertyValue -InputObject $item -PropertyName 'displayName' -DefaultValue '')
                $upn = [string](Get-SafePropertyValue -InputObject $item -PropertyName 'userPrincipalName' -DefaultValue '')
                $odataType = [string](Get-SafePropertyValue -InputObject $item -PropertyName '@odata.type' -DefaultValue '')

                if (-not [string]::IsNullOrWhiteSpace($objId)) {
                    $label = if (-not [string]::IsNullOrWhiteSpace($upn)) {
                        "$displayName ($upn)"
                    }
                    elseif (-not [string]::IsNullOrWhiteSpace($displayName)) {
                        $displayName
                    }
                    else {
                        $objId
                    }

                    $resolved[$objId] = [pscustomobject]@{
                        id          = $objId
                        displayName = $label
                        objectType  = $odataType -replace '^#microsoft\.graph\.', ''
                    }
                }
            }
        }
        catch {
            Write-Warning "Nao foi possivel resolver um lote de objetos de diretorio via getByIds: $($_.Exception.Message). Os IDs originais serao mantidos no relatorio."
        }
    }

    return $resolved
}

function ConvertTo-DisplayList {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object[]]$Values,

        [Parameter(Mandatory = $true)]
        [hashtable]$NameMap
    )

    $output = @()
    foreach ($val in @($Values)) {
        if ($null -eq $val) { continue }
        $strVal = [string]$val
        if ([string]::IsNullOrWhiteSpace($strVal)) { continue }

        if ($NameMap.ContainsKey($strVal)) {
            $output += $NameMap[$strVal].displayName
        }
        else {
            $output += $strVal
        }
    }
    return @($output)
}

function Resolve-OutputFilePaths {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$PathInput
    )

    $normalized = $PathInput.Trim()
    $extension = [System.IO.Path]::GetExtension($normalized)

    if ($extension -ieq '.json') {
        return [pscustomobject]@{
            JsonPath = $normalized
            HtmlPath = [System.IO.Path]::ChangeExtension($normalized, '.html')
        }
    }
    elseif ($extension -ieq '.html' -or $extension -ieq '.htm') {
        return [pscustomobject]@{
            JsonPath = [System.IO.Path]::ChangeExtension($normalized, '.json')
            HtmlPath = $normalized
        }
    }
    else {
        return [pscustomobject]@{
            JsonPath = Join-Path -Path $normalized -ChildPath 'entra-conditional-access-report.json'
            HtmlPath = Join-Path -Path $normalized -ChildPath 'entra-conditional-access-report.html'
        }
    }
}

function New-ConditionalAccessHtmlReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Report
    )

    $encode = {
        param([object]$Value)
        if ($null -eq $Value) { return '' }
        return [System.Net.WebUtility]::HtmlEncode([string]$Value)
    }

    $rowsBuilder = [System.Text.StringBuilder]::new()
    foreach ($policy in @($Report.policies)) {
        $stateClass = switch ($policy.state) {
            'enabled' { 'badge-enabled' }
            'enabledForReportingButNotEnforced' { 'badge-report' }
            default { 'badge-disabled' }
        }

        $includeUsersText = (@($policy.users.includeUsers) -join ', ')
        $includeGroupsText = (@($policy.users.includeGroups) -join ', ')
        $excludeUsersText = (@($policy.users.excludeUsers) -join ', ')
        $excludeGroupsText = (@($policy.users.excludeGroups) -join ', ')
        $includeAppsText = (@($policy.applications.includeApplications) -join ', ')
        $grantControlsText = if (@($policy.grantControls.builtInControls).Count -gt 0) {
            "$($policy.grantControls.operator): $(@($policy.grantControls.builtInControls) -join ', ')"
        }
        elseif (-not [string]::IsNullOrWhiteSpace($policy.grantControls.authenticationStrength)) {
            "$($policy.grantControls.operator): AuthStrength ($($policy.grantControls.authenticationStrength))"
        }
        else {
            'Nenhum'
        }

        $sessionItems = @()
        if ($policy.sessionControls.signInFrequencyEnabled) {
            $sessionItems += "SignInFreq ($($policy.sessionControls.signInFrequencyValue) $($policy.sessionControls.signInFrequencyType))"
        }
        if ($policy.sessionControls.persistentBrowserEnabled) {
            $sessionItems += "PersistentBrowser ($($policy.sessionControls.persistentBrowserMode))"
        }
        if ($policy.sessionControls.cloudAppSecurityEnabled) {
            $sessionItems += "CloudAppSecurity ($($policy.sessionControls.cloudAppSecurityType))"
        }
        if ($policy.sessionControls.appEnforcedRestrictionsEnabled) {
            $sessionItems += 'AppEnforcedRestrictions'
        }
        if (-not [string]::IsNullOrWhiteSpace($policy.sessionControls.continuousAccessEvaluationMode)) {
            $sessionItems += "CAE ($($policy.sessionControls.continuousAccessEvaluationMode))"
        }
        $sessionText = if ($sessionItems.Count -gt 0) { $sessionItems -join '; ' } else { 'Padrao' }

        $targetSummary = @(
            if (-not [string]::IsNullOrWhiteSpace($includeUsersText)) { "Usuarios: $includeUsersText" }
            if (-not [string]::IsNullOrWhiteSpace($includeGroupsText)) { "Grupos: $includeGroupsText" }
        ) -join ' | '

        $excludeSummary = @(
            if (-not [string]::IsNullOrWhiteSpace($excludeUsersText)) { "Usuarios: $excludeUsersText" }
            if (-not [string]::IsNullOrWhiteSpace($excludeGroupsText)) { "Grupos: $excludeGroupsText" }
        ) -join ' | '

        if ([string]::IsNullOrWhiteSpace($targetSummary)) { $targetSummary = 'Nao especificado' }
        if ([string]::IsNullOrWhiteSpace($excludeSummary)) { $excludeSummary = 'Nenhuma' }

        $null = $rowsBuilder.AppendLine(@"
            <tr>
                <td><strong>$(& $encode $policy.displayName)</strong><br><span class="muted">$(& $encode $policy.id)</span></td>
                <td><span class="badge $stateClass">$(& $encode $policy.state)</span></td>
                <td>$(& $encode $targetSummary)</td>
                <td>$(& $encode $excludeSummary)</td>
                <td>$(& $encode $includeAppsText)</td>
                <td>$(& $encode $grantControlsText)</td>
                <td>$(& $encode $sessionText)</td>
            </tr>
"@)
    }

    $summary = $Report.summary
    $meta = $Report.metadata

    return @"
<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Relatorio de Acesso Condicional - Microsoft Entra ID</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, sans-serif; margin: 24px; background: #f4f6f9; color: #1f2937; }
        h1 { margin-bottom: 4px; color: #0f3a66; }
        .subtitle { color: #4b5563; font-size: 0.92rem; margin-bottom: 20px; }
        .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 24px; }
        .card { background: #ffffff; border: 1px solid #e5e7eb; border-radius: 6px; padding: 14px 16px; }
        .card .label { font-size: 0.8rem; color: #6b7280; text-transform: uppercase; letter-spacing: 0.03em; }
        .card .value { font-size: 1.65rem; font-weight: 700; color: #0f3a66; margin-top: 4px; }
        table { width: 100%; border-collapse: collapse; background: #ffffff; border: 1px solid #e5e7eb; border-radius: 6px; overflow: hidden; font-size: 0.86rem; }
        th, td { padding: 10px 12px; border-bottom: 1px solid #e5e7eb; text-align: left; vertical-align: top; }
        th { background: #0f3a66; color: #ffffff; font-weight: 600; }
        tr:hover { background: #f9fafb; }
        .muted { color: #6b7280; font-size: 0.76rem; }
        .badge { display: inline-block; padding: 3px 8px; border-radius: 12px; font-size: 0.75rem; font-weight: 600; }
        .badge-enabled { background: #dcfce7; color: #166534; }
        .badge-report { background: #fef3c7; color: #92400e; }
        .badge-disabled { background: #fee2e2; color: #991b1b; }
        .footer { margin-top: 18px; font-size: 0.8rem; color: #6b7280; }
    </style>
</head>
<body>
    <h1>Relatorio de Politicas de Acesso Condicional</h1>
    <div class="subtitle">
        Tenant: <strong>$(& $encode $meta.tenantId)</strong> |
        Gerado em (UTC): <strong>$(& $encode $meta.generatedAtUtc)</strong>
    </div>
    <div class="cards">
        <div class="card"><div class="label">Total de Politicas</div><div class="value">$(& $encode $summary.totalPolicies)</div></div>
        <div class="card"><div class="label">Habilitadas</div><div class="value">$(& $encode $summary.enabledPolicies)</div></div>
        <div class="card"><div class="label">Somente Relatorio</div><div class="value">$(& $encode $summary.reportOnlyPolicies)</div></div>
        <div class="card"><div class="label">Desabilitadas</div><div class="value">$(& $encode $summary.disabledPolicies)</div></div>
        <div class="card"><div class="label">Exigem MFA</div><div class="value">$(& $encode $summary.policiesRequiringMfa)</div></div>
        <div class="card"><div class="label">Dispositivo Compatível</div><div class="value">$(& $encode $summary.policiesRequiringCompliantDevice)</div></div>
    </div>
    <table>
        <thead>
            <tr>
                <th>Politica</th>
                <th>Estado</th>
                <th>Inclusoes (Usuarios/Grupos)</th>
                <th>Exclusoes (Usuarios/Grupos)</th>
                <th>Aplicativos Incluidos</th>
                <th>Grant Controls</th>
                <th>Session Controls</th>
            </tr>
        </thead>
        <tbody>
$($rowsBuilder.ToString())
        </tbody>
    </table>
    <div class="footer">
        Relatorio local gerado por Export-EntraConditionalAccessReport.ps1 sem dependencias externas.
    </div>
</body>
</html>
"@
}

$requiredModules = @(
    'Microsoft.Graph.Authentication',
    'Microsoft.Graph.Identity.SignIns'
)
$requiredScopes = @(
    'Policy.Read.All',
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

    Write-Verbose 'Coletando politicas de Acesso Condicional...'
    $rawPolicies = @(Get-MgIdentityConditionalAccessPolicy -All -ErrorAction Stop)

    $allDirectoryIds = @()
    foreach ($policy in $rawPolicies) {
        $usersCond = Get-SafePropertyValue -InputObject (Get-SafePropertyValue -InputObject $policy -PropertyName 'Conditions') -PropertyName 'Users'
        if ($null -ne $usersCond) {
            $allDirectoryIds += @(Get-SafePropertyValue -InputObject $usersCond -PropertyName 'IncludeUsers' -DefaultValue @())
            $allDirectoryIds += @(Get-SafePropertyValue -InputObject $usersCond -PropertyName 'ExcludeUsers' -DefaultValue @())
            $allDirectoryIds += @(Get-SafePropertyValue -InputObject $usersCond -PropertyName 'IncludeGroups' -DefaultValue @())
            $allDirectoryIds += @(Get-SafePropertyValue -InputObject $usersCond -PropertyName 'ExcludeGroups' -DefaultValue @())
        }
    }

    $nameMap = Resolve-DirectoryObjectNames -Ids $allDirectoryIds
    $processedPolicies = @()

    foreach ($policy in $rawPolicies) {
        $conditions = Get-SafePropertyValue -InputObject $policy -PropertyName 'Conditions'
        $usersCond = Get-SafePropertyValue -InputObject $conditions -PropertyName 'Users'
        $appsCond = Get-SafePropertyValue -InputObject $conditions -PropertyName 'Applications'
        $platformsCond = Get-SafePropertyValue -InputObject $conditions -PropertyName 'Platforms'
        $locationsCond = Get-SafePropertyValue -InputObject $conditions -PropertyName 'Locations'
        $grantControls = Get-SafePropertyValue -InputObject $policy -PropertyName 'GrantControls'
        $sessionControls = Get-SafePropertyValue -InputObject $policy -PropertyName 'SessionControls'

        $includeUsersRaw = @(Get-SafePropertyValue -InputObject $usersCond -PropertyName 'IncludeUsers' -DefaultValue @())
        $excludeUsersRaw = @(Get-SafePropertyValue -InputObject $usersCond -PropertyName 'ExcludeUsers' -DefaultValue @())
        $includeGroupsRaw = @(Get-SafePropertyValue -InputObject $usersCond -PropertyName 'IncludeGroups' -DefaultValue @())
        $excludeGroupsRaw = @(Get-SafePropertyValue -InputObject $usersCond -PropertyName 'ExcludeGroups' -DefaultValue @())
        $includeRolesRaw = @(Get-SafePropertyValue -InputObject $usersCond -PropertyName 'IncludeRoles' -DefaultValue @())
        $excludeRolesRaw = @(Get-SafePropertyValue -InputObject $usersCond -PropertyName 'ExcludeRoles' -DefaultValue @())

        $builtInControls = @(Get-SafePropertyValue -InputObject $grantControls -PropertyName 'BuiltInControls' -DefaultValue @() | ForEach-Object { [string]$_ })
        $authStrengthObj = Get-SafePropertyValue -InputObject $grantControls -PropertyName 'AuthenticationStrength'
        $authStrengthName = [string](Get-SafePropertyValue -InputObject $authStrengthObj -PropertyName 'DisplayName' -DefaultValue '')

        $signInFreq = Get-SafePropertyValue -InputObject $sessionControls -PropertyName 'SignInFrequency'
        $persistentBrowser = Get-SafePropertyValue -InputObject $sessionControls -PropertyName 'PersistentBrowser'
        $cloudAppSec = Get-SafePropertyValue -InputObject $sessionControls -PropertyName 'CloudAppSecurity'
        $appEnforced = Get-SafePropertyValue -InputObject $sessionControls -PropertyName 'ApplicationEnforcedRestrictions'
        $cae = Get-SafePropertyValue -InputObject $sessionControls -PropertyName 'ContinuousAccessEvaluation'

        $createdRaw = Get-SafePropertyValue -InputObject $policy -PropertyName 'CreatedDateTime'
        $modifiedRaw = Get-SafePropertyValue -InputObject $policy -PropertyName 'ModifiedDateTime'

        $processedPolicies += [pscustomobject]@{
            id               = [string](Get-SafePropertyValue -InputObject $policy -PropertyName 'Id' -DefaultValue '')
            displayName      = [string](Get-SafePropertyValue -InputObject $policy -PropertyName 'DisplayName' -DefaultValue '')
            state            = [string](Get-SafePropertyValue -InputObject $policy -PropertyName 'State' -DefaultValue 'unknown')
            createdDateTime  = if ($null -ne $createdRaw) { ([datetime]$createdRaw).ToUniversalTime().ToString('o') } else { $null }
            modifiedDateTime = if ($null -ne $modifiedRaw) { ([datetime]$modifiedRaw).ToUniversalTime().ToString('o') } else { $null }
            users            = [pscustomobject]@{
                includeUsers  = ConvertTo-DisplayList -Values $includeUsersRaw -NameMap $nameMap
                excludeUsers  = ConvertTo-DisplayList -Values $excludeUsersRaw -NameMap $nameMap
                includeGroups = ConvertTo-DisplayList -Values $includeGroupsRaw -NameMap $nameMap
                excludeGroups = ConvertTo-DisplayList -Values $excludeGroupsRaw -NameMap $nameMap
                includeRoles  = @($includeRolesRaw | ForEach-Object { [string]$_ })
                excludeRoles  = @($excludeRolesRaw | ForEach-Object { [string]$_ })
            }
            applications     = [pscustomobject]@{
                includeApplications = @(Get-SafePropertyValue -InputObject $appsCond -PropertyName 'IncludeApplications' -DefaultValue @() | ForEach-Object { [string]$_ })
                excludeApplications = @(Get-SafePropertyValue -InputObject $appsCond -PropertyName 'ExcludeApplications' -DefaultValue @() | ForEach-Object { [string]$_ })
                includeUserActions  = @(Get-SafePropertyValue -InputObject $appsCond -PropertyName 'IncludeUserActions' -DefaultValue @() | ForEach-Object { [string]$_ })
            }
            conditions       = [pscustomobject]@{
                clientAppTypes   = @(Get-SafePropertyValue -InputObject $conditions -PropertyName 'ClientAppTypes' -DefaultValue @() | ForEach-Object { [string]$_ })
                userRiskLevels   = @(Get-SafePropertyValue -InputObject $conditions -PropertyName 'UserRiskLevels' -DefaultValue @() | ForEach-Object { [string]$_ })
                signInRiskLevels = @(Get-SafePropertyValue -InputObject $conditions -PropertyName 'SignInRiskLevels' -DefaultValue @() | ForEach-Object { [string]$_ })
                includePlatforms = @(Get-SafePropertyValue -InputObject $platformsCond -PropertyName 'IncludePlatforms' -DefaultValue @() | ForEach-Object { [string]$_ })
                excludePlatforms = @(Get-SafePropertyValue -InputObject $platformsCond -PropertyName 'ExcludePlatforms' -DefaultValue @() | ForEach-Object { [string]$_ })
                includeLocations = @(Get-SafePropertyValue -InputObject $locationsCond -PropertyName 'IncludeLocations' -DefaultValue @() | ForEach-Object { [string]$_ })
                excludeLocations = @(Get-SafePropertyValue -InputObject $locationsCond -PropertyName 'ExcludeLocations' -DefaultValue @() | ForEach-Object { [string]$_ })
            }
            grantControls    = [pscustomobject]@{
                operator                    = [string](Get-SafePropertyValue -InputObject $grantControls -PropertyName 'Operator' -DefaultValue '')
                builtInControls             = $builtInControls
                customAuthenticationFactors = @(Get-SafePropertyValue -InputObject $grantControls -PropertyName 'CustomAuthenticationFactors' -DefaultValue @() | ForEach-Object { [string]$_ })
                termsOfUse                  = @(Get-SafePropertyValue -InputObject $grantControls -PropertyName 'TermsOfUse' -DefaultValue @() | ForEach-Object { [string]$_ })
                authenticationStrength      = $authStrengthName
            }
            sessionControls  = [pscustomobject]@{
                signInFrequencyEnabled         = [bool](Get-SafePropertyValue -InputObject $signInFreq -PropertyName 'IsEnabled' -DefaultValue $false)
                signInFrequencyValue           = Get-SafePropertyValue -InputObject $signInFreq -PropertyName 'Value' -DefaultValue $null
                signInFrequencyType            = [string](Get-SafePropertyValue -InputObject $signInFreq -PropertyName 'Type' -DefaultValue '')
                persistentBrowserEnabled       = [bool](Get-SafePropertyValue -InputObject $persistentBrowser -PropertyName 'IsEnabled' -DefaultValue $false)
                persistentBrowserMode          = [string](Get-SafePropertyValue -InputObject $persistentBrowser -PropertyName 'Mode' -DefaultValue '')
                cloudAppSecurityEnabled        = [bool](Get-SafePropertyValue -InputObject $cloudAppSec -PropertyName 'IsEnabled' -DefaultValue $false)
                cloudAppSecurityType           = [string](Get-SafePropertyValue -InputObject $cloudAppSec -PropertyName 'CloudAppSecurityType' -DefaultValue '')
                appEnforcedRestrictionsEnabled = [bool](Get-SafePropertyValue -InputObject $appEnforced -PropertyName 'IsEnabled' -DefaultValue $false)
                continuousAccessEvaluationMode = [string](Get-SafePropertyValue -InputObject $cae -PropertyName 'Mode' -DefaultValue '')
            }
        }
    }

    $sortedPolicies = @($processedPolicies | Sort-Object -Property state, displayName)
    $summary = [pscustomobject]@{
        totalPolicies                    = $sortedPolicies.Count
        enabledPolicies                  = @($sortedPolicies | Where-Object { $_.state -eq 'enabled' }).Count
        reportOnlyPolicies               = @($sortedPolicies | Where-Object { $_.state -eq 'enabledForReportingButNotEnforced' }).Count
        disabledPolicies                 = @($sortedPolicies | Where-Object { $_.state -eq 'disabled' }).Count
        policiesTargetingAllUsers        = @($sortedPolicies | Where-Object { $_.users.includeUsers -contains 'All' }).Count
        policiesWithUserOrGroupExclusion = @($sortedPolicies | Where-Object { @($_.users.excludeUsers).Count -gt 0 -or @($_.users.excludeGroups).Count -gt 0 }).Count
        policiesRequiringMfa             = @($sortedPolicies | Where-Object { $_.grantControls.builtInControls -contains 'mfa' -or -not [string]::IsNullOrWhiteSpace($_.grantControls.authenticationStrength) }).Count
        policiesRequiringCompliantDevice = @($sortedPolicies | Where-Object { $_.grantControls.builtInControls -contains 'compliantDevice' }).Count
        policiesBlockingAccess           = @($sortedPolicies | Where-Object { $_.grantControls.builtInControls -contains 'block' }).Count
    }

    $report = [pscustomobject]@{
        metadata = [pscustomobject]@{
            reportName     = 'Entra ID Conditional Access Policies Report'
            tenantId       = $TenantId
            generatedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
            requiredScopes = $requiredScopes
            schemaVersion  = '1.0'
        }
        summary  = $summary
        policies = $sortedPolicies
    }

    $outputFiles = Resolve-OutputFilePaths -PathInput $OutputPath
    $jsonContent = $report | ConvertTo-Json -Depth 12
    $htmlContent = New-ConditionalAccessHtmlReport -Report $report

    if ($PSCmdlet.ShouldProcess($outputFiles.JsonPath, 'Gravar relatorio JSON de Acesso Condicional')) {
        $jsonDir = Split-Path -Path $outputFiles.JsonPath -Parent
        if (-not [string]::IsNullOrWhiteSpace($jsonDir) -and -not (Test-Path -Path $jsonDir)) {
            New-Item -Path $jsonDir -ItemType Directory -Force | Out-Null
        }
        Set-Content -Path $outputFiles.JsonPath -Value $jsonContent -Encoding UTF8 -ErrorAction Stop
        Write-Verbose "Relatorio JSON gravado em '$($outputFiles.JsonPath)'."
    }

    if ($PSCmdlet.ShouldProcess($outputFiles.HtmlPath, 'Gravar resumo HTML local de Acesso Condicional')) {
        $htmlDir = Split-Path -Path $outputFiles.HtmlPath -Parent
        if (-not [string]::IsNullOrWhiteSpace($htmlDir) -and -not (Test-Path -Path $htmlDir)) {
            New-Item -Path $htmlDir -ItemType Directory -Force | Out-Null
        }
        Set-Content -Path $outputFiles.HtmlPath -Value $htmlContent -Encoding UTF8 -ErrorAction Stop
        Write-Verbose "Resumo HTML gravado em '$($outputFiles.HtmlPath)'."
    }

    Write-Output ([pscustomobject]@{
        tenantId      = $TenantId
        totalPolicies = $summary.totalPolicies
        jsonPath      = $outputFiles.JsonPath
        htmlPath      = $outputFiles.HtmlPath
    })
}
finally {
    if ($connectedByScript) {
        Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
        Write-Verbose 'Sessao Microsoft Graph desconectada pelo script.'
    }
}
