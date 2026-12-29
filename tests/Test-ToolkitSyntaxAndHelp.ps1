#Requires -Version 7.0

<#
.SYNOPSIS
    Valida sintaxe AST, Comment-Based Help e guardas operacionais dos scripts PowerShell do toolkit.

.DESCRIPTION
    Percorre todos os scripts em src\**\*.ps1 (além do próprio script de teste e de scripts extras opcionais)
    usando [System.Management.Automation.Language.Parser]::ParseFile. Verifica ausência de erros de sintaxe AST,
    presença de Comment-Based Help completo (.SYNOPSIS, .DESCRIPTION, .PARAMETER e .EXAMPLE), existência de
    pelo menos um parâmetro Mandatory nos scripts operacionais e presença de checagem Get-Module -ListAvailable
    nos scripts do diretório src do m365-toolkit.

.PARAMETER SourcePath
    Caminho para a pasta raiz dos scripts operacionais do toolkit. Por padrão, usa caminho relativo ..\src.

.PARAMETER ExtraScripts
    Lista opcional de caminhos adicionais de scripts .ps1 fora de SourcePath que também devem ser validados
    quanto a AST, Comment-Based Help e ao menos um parâmetro Mandatory.

.EXAMPLE
    .\tests\Test-ToolkitSyntaxAndHelp.ps1

    Executa a validação completa nos 12 scripts de ..\src e no próprio Test-ToolkitSyntaxAndHelp.ps1.

.EXAMPLE
    .\tests\Test-ToolkitSyntaxAndHelp.ps1 -ExtraScripts '..\infraestrutura-ia\scripts\Test-AiGatewayBaseline.ps1'

    Executa a validação no toolkit e inclui um script adicional de outro repositório para conferência de AST e help.

.NOTES
    Autor: Elliveltho Barbosa
    Requer: PowerShell 7.0+ para execução direta (a análise via AST é compatível com Windows PowerShell 5.1+).
    Somente leitura: não realiza conexões de rede nem altera arquivos do repositório.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateNotNullOrEmpty()]
    [string]$SourcePath = (Join-Path -Path $PSScriptRoot -ChildPath '..\src'),

    [Parameter(Mandatory = $false)]
    [string[]]$ExtraScripts = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$resolvedSource = Resolve-Path -LiteralPath $SourcePath -ErrorAction Stop
$sourceRoot = $resolvedSource.ProviderPath

$toolkitScripts = @(
    Get-ChildItem -LiteralPath $sourceRoot -Filter '*.ps1' -Recurse -File |
        Sort-Object -Property FullName |
        Select-Object -ExpandProperty FullName
)

$selfScript = $PSCommandPath
if ([string]::IsNullOrWhiteSpace($selfScript)) {
    $selfScript = $MyInvocation.MyCommand.Path
}

$targets = [System.Collections.Generic.List[hashtable]]::new()

foreach ($path in $toolkitScripts) {
    $targets.Add(@{
        Path                = $path
        Category            = 'ToolkitSrc'
        RequireModuleGuard  = $true
        RequireMandatory    = $true
    })
}

if (-not [string]::IsNullOrWhiteSpace($selfScript) -and (Test-Path -LiteralPath $selfScript)) {
    $targets.Add(@{
        Path                = (Resolve-Path -LiteralPath $selfScript).ProviderPath
        Category            = 'TestScript'
        RequireModuleGuard  = $false
        RequireMandatory    = $false
    })
}

foreach ($extra in $ExtraScripts) {
    if ([string]::IsNullOrWhiteSpace($extra)) {
        continue
    }
    $resolvedExtra = (Resolve-Path -LiteralPath $extra -ErrorAction Stop).ProviderPath
    $targets.Add(@{
        Path                = $resolvedExtra
        Category            = 'ExtraScript'
        RequireModuleGuard  = $false
        RequireMandatory    = $true
    })
}

$results = [System.Collections.Generic.List[pscustomobject]]::new()
$failures = 0

foreach ($target in $targets) {
    $filePath = $target.Path
    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($filePath, [ref]$tokens, [ref]$parseErrors)

    $issues = [System.Collections.Generic.List[string]]::new()

    $astErrorCount = if ($null -ne $parseErrors) { $parseErrors.Count } else { 0 }
    if ($astErrorCount -gt 0) {
        foreach ($err in $parseErrors) {
            $issues.Add("AST(L$($err.Extent.StartLineNumber)): $($err.Message)")
        }
    }

    $help = $ast.GetHelpContent()
    $hasSynopsis = $false
    $hasDescription = $false
    $helpParamCount = 0
    $helpExampleCount = 0

    if ($null -eq $help) {
        $issues.Add('Comment-Based Help ausente ($ast.GetHelpContent() retornou nulo)')
    } else {
        $hasSynopsis = -not [string]::IsNullOrWhiteSpace($help.Synopsis)
        $hasDescription = -not [string]::IsNullOrWhiteSpace($help.Description)
        $helpParamCount = if ($null -ne $help.Parameters) { $help.Parameters.Count } else { 0 }
        $helpExampleCount = if ($null -ne $help.Examples) { $help.Examples.Count } else { 0 }

        if (-not $hasSynopsis) {
            $issues.Add('Help sem .SYNOPSIS')
        }
        if (-not $hasDescription) {
            $issues.Add('Help sem .DESCRIPTION')
        }
        if ($helpParamCount -lt 1) {
            $issues.Add('Help sem .PARAMETER')
        }
        if ($helpExampleCount -lt 1) {
            $issues.Add('Help sem .EXAMPLE')
        }
    }

    $mandatoryCount = 0
    if ($null -ne $ast.ParamBlock) {
        foreach ($paramAst in $ast.ParamBlock.Parameters) {
            foreach ($attr in $paramAst.Attributes) {
                if ($attr.TypeName.Name -eq 'Parameter') {
                    foreach ($namedArg in $attr.NamedArguments) {
                        if ($namedArg.ArgumentName -eq 'Mandatory') {
                            $argText = if ($null -ne $namedArg.Argument) { $namedArg.Argument.Extent.Text } else { '' }
                            if ($null -eq $namedArg.Argument -or $argText -match '^\$?true$|^\s*$') {
                                $mandatoryCount++
                            }
                        }
                    }
                }
            }
        }
    }

    if ($target.RequireMandatory -and $mandatoryCount -lt 1) {
        $issues.Add('Nenhum parametro com Mandatory = $true encontrado')
    }

    $rawContent = Get-Content -LiteralPath $filePath -Raw -Encoding UTF8
    $hasGetModuleListAvailable = $rawContent -match 'Get-Module\s+-ListAvailable'
    if ($target.RequireModuleGuard -and (-not $hasGetModuleListAvailable)) {
        $issues.Add('Ausencia de guarda Get-Module -ListAvailable')
    }

    if ($issues.Count -eq 0) {
        $status = 'PASS'
    } else {
        $status = 'FAIL'
        $failures++
    }

    $results.Add([pscustomobject]@{
        File            = Split-Path -Path $filePath -Leaf
        Category        = $target.Category
        Status          = $status
        AstErrors       = $astErrorCount
        HasSynopsis     = $hasSynopsis
        HasDescription  = $hasDescription
        HelpParams      = $helpParamCount
        HelpExamples    = $helpExampleCount
        MandatoryParams = $mandatoryCount
        HasModuleGuard  = $hasGetModuleListAvailable
        Issues          = ($issues -join '; ')
    })
}

$results | Format-Table -AutoSize

if ($failures -gt 0) {
    throw "Falha na validacao AST/Help: $failures de $($results.Count) script(s) reprovado(s)."
}

Write-Host "QA PASS: $($results.Count)/$($results.Count) scripts validados com 0 erros AST."
