#Requires -Version 7.0

<#
.SYNOPSIS
    Audita atribuicoes permanentes e elegiveis (PIM) em funcoes administrativas do Microsoft Entra ID.

.DESCRIPTION
    Conecta ao Microsoft Graph com permissoes minimas de leitura, coleta as definicoes de funcoes de
    diretorio, as atribuicoes ativas (permanentes ou ativadas via PIM) e as atribuicoes elegiveis do
    Privileged Identity Management (PIM). Caso o tenant nao possua licenciamento ou acesso as APIs de
    eligibilidade do PIM, o script registra aviso e continua com a auditoria de atribuicoes ativas
    disponiveis.

    Exporta o resultado consolidado em formato JSON estruturado com resumo executivo para governanca
    de menor privilegio (Zero Trust / MS-102).

.PARAMETER TenantId
    Identificador GUID do tenant ou dominio verificado do Microsoft Entra ID (exemplo:
    00000000-0000-0000-0000-000000000000 ou contoso.onmicrosoft.com).

.PARAMETER OutputPath
    Caminho do arquivo JSON de saida ou diretorio de destino onde sera gravado o arquivo
    entra-privileged-role-audit.json.

.EXAMPLE
    .\Get-EntraPrivilegedRoleAssignmentAudit.ps1 -TenantId '00000000-0000-0000-0000-000000000000' -OutputPath './output/pim-audit.json'

    Audita atribuicoes permanentes e elegiveis em funcoes administrativas do tenant e grava o
    relatorio JSON em ./output/pim-audit.json.

.EXAMPLE
    .\Get-EntraPrivilegedRoleAssignmentAudit.ps1 -TenantId '00000000-0000-0000-0000-000000000000' -OutputPath './output/entra' -WhatIf

    Executa a auditoria em modo somente simulacao sem criar diretorios ou gravar o arquivo de saida.

.NOTES
    Autor: Elliveltho Barbosa
    Permissoes Graph minimas (Delegated): RoleManagement.Read.Directory, Directory.Read.All
    Modulos obrigatorios: Microsoft.Graph.Authentication, Microsoft.Graph.Identity.Governance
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

function Resolve-DirectoryPrincipals {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$Ids
    )

    $map = @{}
    $guidPattern = '^(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    $uniqueIds = @(
        $Ids |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and ($_ -match $guidPattern) } |
        Select-Object -Unique
    )

    if ($uniqueIds.Count -eq 0) {
        return $map
    }

    $batchSize = 1000
    for ($i = 0; $i -lt $uniqueIds.Count; $i += $batchSize) {
        $endIndex = [Math]::Min($i + $batchSize - 1, $uniqueIds.Count - 1)
        $chunk = @($uniqueIds[$i..$endIndex])
        $body = @{ ids = $chunk } | ConvertTo-Json -Depth 4

        try {
            $response = Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/directoryObjects/getByIds' -Body $body -ContentType 'application/json' -ErrorAction Stop
            $items = @(Get-SafePropertyValue -InputObject $response -PropertyName 'value' -DefaultValue @())
            foreach ($item in $items) {
                $objId = [string](Get-SafePropertyValue -InputObject $item -PropertyName 'id' -DefaultValue '')
                if ([string]::IsNullOrWhiteSpace($objId)) { continue }

                $odataType = [string](Get-SafePropertyValue -InputObject $item -PropertyName '@odata.type' -DefaultValue '')
                $map[$objId] = [pscustomobject]@{
                    displayName       = [string](Get-SafePropertyValue -InputObject $item -PropertyName 'displayName' -DefaultValue $objId)
                    userPrincipalName = [string](Get-SafePropertyValue -InputObject $item -PropertyName 'userPrincipalName' -DefaultValue '')
                    principalType     = ($odataType -replace '^#microsoft\.graph\.', '')
                }
            }
        }
        catch {
            Write-Warning "Falha ao resolver lote de principals via getByIds: $($_.Exception.Message). IDs originais serao mantidos."
        }
    }

    return $map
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
    'Microsoft.Graph.Identity.Governance'
)
$requiredScopes = @(
    'RoleManagement.Read.Directory',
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

    Write-Verbose 'Coletando definicoes de funcoes de diretorio do Entra ID...'
    $roleDefinitions = @(Get-MgRoleManagementDirectoryRoleDefinition -All -ErrorAction Stop)
    $roleDefMap = @{}
    foreach ($rd in $roleDefinitions) {
        $rdId = [string](Get-SafePropertyValue -InputObject $rd -PropertyName 'Id' -DefaultValue '')
        if (-not [string]::IsNullOrWhiteSpace($rdId)) {
            $roleDefMap[$rdId] = [pscustomobject]@{
                displayName = [string](Get-SafePropertyValue -InputObject $rd -PropertyName 'DisplayName' -DefaultValue $rdId)
                isBuiltIn   = [bool](Get-SafePropertyValue -InputObject $rd -PropertyName 'IsBuiltIn' -DefaultValue $false)
                isEnabled   = [bool](Get-SafePropertyValue -InputObject $rd -PropertyName 'IsEnabled' -DefaultValue $true)
            }
        }
    }

    $pimAvailable = $true
    $activeInstances = @()
    $eligibleInstances = @()

    try {
        Write-Verbose 'Coletando atribuicoes ativas (roleAssignmentScheduleInstances)...'
        $activeInstances = @(Get-MgRoleManagementDirectoryRoleAssignmentScheduleInstance -All -ErrorAction Stop)
    }
    catch {
        $pimAvailable = $false
        Write-Warning "API roleAssignmentScheduleInstances indisponivel ($($_.Exception.Message)). Aplicando fallback para atribuicoes estaticas Get-MgRoleManagementDirectoryRoleAssignment."
        $fallbackAssignments = @(Get-MgRoleManagementDirectoryRoleAssignment -All -ErrorAction Stop)
        foreach ($fa in $fallbackAssignments) {
            $activeInstances += [pscustomobject]@{
                Id               = Get-SafePropertyValue -InputObject $fa -PropertyName 'Id'
                RoleDefinitionId = Get-SafePropertyValue -InputObject $fa -PropertyName 'RoleDefinitionId'
                PrincipalId      = Get-SafePropertyValue -InputObject $fa -PropertyName 'PrincipalId'
                DirectoryScopeId = Get-SafePropertyValue -InputObject $fa -PropertyName 'DirectoryScopeId'
                AssignmentType   = 'Assigned'
                MemberType       = 'Direct'
                StartDateTime    = $null
                EndDateTime      = $null
            }
        }
    }

    if ($pimAvailable) {
        try {
            Write-Verbose 'Coletando atribuicoes elegiveis PIM (roleEligibilityScheduleInstances)...'
            $eligibleInstances = @(Get-MgRoleManagementDirectoryRoleEligibilityScheduleInstance -All -ErrorAction Stop)
        }
        catch {
            $pimAvailable = $false
            Write-Warning "API roleEligibilityScheduleInstances indisponivel ($($_.Exception.Message)). Atribuicoes elegiveis PIM nao puderam ser coletadas."
        }
    }

    $principalIds = @()
    foreach ($inst in $activeInstances) {
        $principalIds += [string](Get-SafePropertyValue -InputObject $inst -PropertyName 'PrincipalId' -DefaultValue '')
    }
    foreach ($inst in $eligibleInstances) {
        $principalIds += [string](Get-SafePropertyValue -InputObject $inst -PropertyName 'PrincipalId' -DefaultValue '')
    }

    $principalMap = Resolve-DirectoryPrincipals -Ids $principalIds
    $records = @()

    foreach ($inst in $activeInstances) {
        $roleDefId = [string](Get-SafePropertyValue -InputObject $inst -PropertyName 'RoleDefinitionId' -DefaultValue '')
        $principalId = [string](Get-SafePropertyValue -InputObject $inst -PropertyName 'PrincipalId' -DefaultValue '')
        $assignmentTypeRaw = [string](Get-SafePropertyValue -InputObject $inst -PropertyName 'AssignmentType' -DefaultValue 'Assigned')
        $startRaw = Get-SafePropertyValue -InputObject $inst -PropertyName 'StartDateTime'
        $endRaw = Get-SafePropertyValue -InputObject $inst -PropertyName 'EndDateTime'

        $roleInfo = if ($roleDefMap.ContainsKey($roleDefId)) { $roleDefMap[$roleDefId] } else { [pscustomobject]@{ displayName = $roleDefId; isBuiltIn = $false; isEnabled = $true } }
        $principalInfo = if ($principalMap.ContainsKey($principalId)) { $principalMap[$principalId] } else { [pscustomobject]@{ displayName = $principalId; userPrincipalName = ''; principalType = 'unknown' } }

        $classification = if ($assignmentTypeRaw -ieq 'Activated') {
            'ActivatedEligible'
        }
        else {
            'Permanent'
        }

        $records += [pscustomobject]@{
            id                     = [string](Get-SafePropertyValue -InputObject $inst -PropertyName 'Id' -DefaultValue '')
            roleDefinitionId       = $roleDefId
            roleDisplayName        = $roleInfo.displayName
            isBuiltInRole          = $roleInfo.isBuiltIn
            principalId            = $principalId
            principalDisplayName   = $principalInfo.displayName
            userPrincipalName      = $principalInfo.userPrincipalName
            principalType          = $principalInfo.principalType
            assignmentState        = 'Active'
            assignmentCategory     = $classification
            assignmentType         = $assignmentTypeRaw
            memberType             = [string](Get-SafePropertyValue -InputObject $inst -PropertyName 'MemberType' -DefaultValue '')
            directoryScopeId       = [string](Get-SafePropertyValue -InputObject $inst -PropertyName 'DirectoryScopeId' -DefaultValue '/')
            startDateTimeUtc       = if ($null -ne $startRaw) { ([datetime]$startRaw).ToUniversalTime().ToString('o') } else { $null }
            endDateTimeUtc         = if ($null -ne $endRaw) { ([datetime]$endRaw).ToUniversalTime().ToString('o') } else { $null }
        }
    }

    foreach ($inst in $eligibleInstances) {
        $roleDefId = [string](Get-SafePropertyValue -InputObject $inst -PropertyName 'RoleDefinitionId' -DefaultValue '')
        $principalId = [string](Get-SafePropertyValue -InputObject $inst -PropertyName 'PrincipalId' -DefaultValue '')
        $startRaw = Get-SafePropertyValue -InputObject $inst -PropertyName 'StartDateTime'
        $endRaw = Get-SafePropertyValue -InputObject $inst -PropertyName 'EndDateTime'

        $roleInfo = if ($roleDefMap.ContainsKey($roleDefId)) { $roleDefMap[$roleDefId] } else { [pscustomobject]@{ displayName = $roleDefId; isBuiltIn = $false; isEnabled = $true } }
        $principalInfo = if ($principalMap.ContainsKey($principalId)) { $principalMap[$principalId] } else { [pscustomobject]@{ displayName = $principalId; userPrincipalName = ''; principalType = 'unknown' } }

        $records += [pscustomobject]@{
            id                     = [string](Get-SafePropertyValue -InputObject $inst -PropertyName 'Id' -DefaultValue '')
            roleDefinitionId       = $roleDefId
            roleDisplayName        = $roleInfo.displayName
            isBuiltInRole          = $roleInfo.isBuiltIn
            principalId            = $principalId
            principalDisplayName   = $principalInfo.displayName
            userPrincipalName      = $principalInfo.userPrincipalName
            principalType          = $principalInfo.principalType
            assignmentState        = 'Eligible'
            assignmentCategory     = 'Eligible'
            assignmentType         = 'Eligible'
            memberType             = [string](Get-SafePropertyValue -InputObject $inst -PropertyName 'MemberType' -DefaultValue '')
            directoryScopeId       = [string](Get-SafePropertyValue -InputObject $inst -PropertyName 'DirectoryScopeId' -DefaultValue '/')
            startDateTimeUtc       = if ($null -ne $startRaw) { ([datetime]$startRaw).ToUniversalTime().ToString('o') } else { $null }
            endDateTimeUtc         = if ($null -ne $endRaw) { ([datetime]$endRaw).ToUniversalTime().ToString('o') } else { $null }
        }
    }

    $sortedRecords = @($records | Sort-Object -Property roleDisplayName, assignmentCategory, principalDisplayName)

    $roleBreakdown = @(
        $sortedRecords |
        Group-Object -Property roleDisplayName |
        ForEach-Object {
            $groupItems = @($_.Group)
            [pscustomobject]@{
                roleDisplayName       = $_.Name
                totalAssignments      = $groupItems.Count
                permanentCount        = @($groupItems | Where-Object { $_.assignmentCategory -eq 'Permanent' }).Count
                activatedEligibleCount = @($groupItems | Where-Object { $_.assignmentCategory -eq 'ActivatedEligible' }).Count
                eligibleCount         = @($groupItems | Where-Object { $_.assignmentCategory -eq 'Eligible' }).Count
            }
        } |
        Sort-Object -Property permanentCount, totalAssignments -Descending
    )

    $globalAdminRoleId = '62e90394-69f5-4237-9190-012177145e10'
    $globalAdminRecords = @($sortedRecords | Where-Object { $_.roleDefinitionId -eq $globalAdminRoleId })

    $summary = [pscustomobject]@{
        pimEligibilityApiAvailable = $pimAvailable
        totalAssignments           = $sortedRecords.Count
        permanentAssignments       = @($sortedRecords | Where-Object { $_.assignmentCategory -eq 'Permanent' }).Count
        activatedEligibleCount     = @($sortedRecords | Where-Object { $_.assignmentCategory -eq 'ActivatedEligible' }).Count
        eligibleAssignments        = @($sortedRecords | Where-Object { $_.assignmentCategory -eq 'Eligible' }).Count
        uniquePrincipals           = @($sortedRecords | Select-Object -ExpandProperty principalId -Unique).Count
        globalAdminPermanentCount  = @($globalAdminRecords | Where-Object { $_.assignmentCategory -eq 'Permanent' }).Count
        globalAdminEligibleCount   = @($globalAdminRecords | Where-Object { $_.assignmentCategory -eq 'Eligible' }).Count
        roleBreakdown              = $roleBreakdown
    }

    $report = [pscustomobject]@{
        metadata    = [pscustomobject]@{
            reportName     = 'Entra ID Privileged Role Assignment Audit'
            tenantId       = $TenantId
            generatedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
            requiredScopes = $requiredScopes
            schemaVersion  = '1.0'
        }
        summary     = $summary
        assignments = $sortedRecords
    }

    $jsonPath = Resolve-JsonOutputPath -PathInput $OutputPath -DefaultFileName 'entra-privileged-role-audit.json'
    $jsonContent = $report | ConvertTo-Json -Depth 10

    if ($PSCmdlet.ShouldProcess($jsonPath, 'Gravar auditoria JSON de funcoes privilegiadas')) {
        $parentDir = Split-Path -Path $jsonPath -Parent
        if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -Path $parentDir)) {
            New-Item -Path $parentDir -ItemType Directory -Force | Out-Null
        }
        Set-Content -Path $jsonPath -Value $jsonContent -Encoding UTF8 -ErrorAction Stop
        Write-Verbose "Relatorio JSON gravado em '$jsonPath'."
    }

    Write-Output ([pscustomobject]@{
        tenantId             = $TenantId
        totalAssignments     = $summary.totalAssignments
        permanentAssignments = $summary.permanentAssignments
        eligibleAssignments  = $summary.eligibleAssignments
        jsonPath             = $jsonPath
    })
}
finally {
    if ($connectedByScript) {
        Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
        Write-Verbose 'Sessao Microsoft Graph desconectada pelo script.'
    }
}
