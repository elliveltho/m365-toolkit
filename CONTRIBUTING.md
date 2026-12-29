# Guia de Contribuição

Obrigado por contribuir com o **m365-toolkit**! Este guia define os padrões técnicos e de segurança exigidos para manter a qualidade corporativa (nível **MS-102 Administrator Expert**).

## Pré-requisitos

- **PowerShell 7.0+** (`pwsh`)
- **Git** com respeito ao `.gitignore` e `.gitattributes`
- Conhecimento dos módulos oficiais Microsoft (Graph, ExchangeOnlineManagement, PnP.PowerShell)

## Padrão Obrigatório de Scripts (`.ps1`)

Todo script submetido ao repositório deve conter:

1. `#Requires -Version 7.0`
2. **Comment-Based Help completo em PT-BR**: `.SYNOPSIS`, `.DESCRIPTION`, `.PARAMETER`, ao menos 2 blocos `.EXAMPLE` com placeholders `contoso.onmicrosoft.com` e `.NOTES` detalhando **menor privilégio**.
3. `[CmdletBinding(SupportsShouldProcess = $true)]` com respeito efetivo a `-WhatIf` e `-Confirm`.
4. `Set-StrictMode -Version Latest` e `$ErrorActionPreference = 'Stop'`.
5. Função `Assert-RequiredModules` validando pré-requisitos via `Get-Module -ListAvailable`.
6. Parâmetros obrigatórios anotados com `[Parameter(Mandatory = $true)]` e validação (`ValidatePattern`, `ValidateNotNullOrEmpty`, `[guid]`, `[datetime]`).
7. Bloco `try / finally` garantindo desconexão segura das sessões remotas.
8. Operações **estritamente read-only** (auditoria/inventário).

## Regras Zero-Leak (Bloqueantes)

- **Nunca** inclua tenants, domínios, UPNs, `ClientId`, `TenantId`, nomes de clientes/colegas ou caminhos pessoais reais.
- Utilize sempre: `contoso.onmicrosoft.com`, `https://contoso-admin.sharepoint.com`, `admin@contoso.onmicrosoft.com` e `00000000-0000-0000-0000-000000000000`.
- Nunca submeta arquivos `output/`, `exports/`, `logs/`, `*.local.json`, `*.csv`, `*.xlsx`, `*.log` ou certificados.

## Validação Local Antes do Pull Request

Execute a suíte de validação sintática (AST) e de metadados do toolkit:

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-ToolkitSyntaxAndHelp.ps1
```

## Fluxo de Pull Request

1. Crie uma branch descritiva a partir de `main` (ex.: `feat/exo-transport-rules-audit`).
2. Implemente a alteração mantendo o escopo focado e documentado.
3. Valide sintaxe AST e ausência de dados sensíveis (`gitleaks`, se instalado localmente).
4. Abra o Pull Request descrevendo objetivo, permissões mínimas necessárias e evidência de validação (incluindo execução com `-WhatIf`).
