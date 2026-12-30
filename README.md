# m365-toolkit

[![Gitleaks Secret Scan](https://github.com/elliveltho/m365-toolkit/actions/workflows/gitleaks.yml/badge.svg)](https://github.com/elliveltho/m365-toolkit/actions/workflows/gitleaks.yml)
![PowerShell 7+](https://img.shields.io/badge/PowerShell-7.0%2B-5391FE?logo=powershell&logoColor=white)
![License MIT](https://img.shields.io/badge/License-MIT-green.svg)

Toolkit corporativo de scripts **PowerShell 7** para auditoria, inventário e governança **read-only** em ambientes **Microsoft 365** (nível **MS-102 Administrator Expert**), abrangendo **Entra ID**, **Intune**, **Microsoft Graph**, **Exchange Online**, **SharePoint Online / PnP.PowerShell** e **Microsoft Purview**.

> **Princípio de Segurança (Zero-Leak):** todos os scripts operam sob menor privilégio, respeitam `-WhatIf`, encerram sessões com `try / finally` e utilizam exclusivamente arquivos de configuração e diretórios de saída ignorados pelo Git. Nenhum segredo, identificador real de tenant ou dado de cliente é armazenado neste repositório.

---

## Fluxo Seguro de Execução

```mermaid
flowchart LR
    A["Config Local Ignorada\n(config/config.local.json)"] --> B["Validação de Módulos\n(Assert-RequiredModules)"]
    B --> C["Autenticação Menor Privilégio\n(Interativa / Delegada)"]
    C --> D["Auditoria Read-Only\n(SupportsShouldProcess / -WhatIf)"]
    D --> E["Exportação Local Ignorada\n(./output/*.csv | *.json)"]
```

---

## Catálogo Completo de Scripts (12)

| # | Script | Workload | Módulo(s) PowerShell | Permissões / Role Mínima |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `src/EntraID/Export-EntraConditionalAccessReport.ps1` | Entra ID | `Microsoft.Graph.Authentication`, `Microsoft.Graph.Identity.SignIns` | `Policy.Read.All` (Role: Global Reader / Security Reader) |
| 2 | `src/EntraID/Get-EntraPrivilegedRoleAssignmentAudit.ps1` | Entra ID | `Microsoft.Graph.Authentication`, `Microsoft.Graph.Identity.Governance` / `Identity.DirectoryManagement` | `RoleManagement.Read.Directory`, `Directory.Read.All` |
| 3 | `src/Intune/Get-IntuneDeviceComplianceSummary.ps1` | Intune | `Microsoft.Graph.Authentication`, `Microsoft.Graph.DeviceManagement` | `DeviceManagementManagedDevices.Read.All` |
| 4 | `src/Intune/Export-IntuneStaleDevicesReport.ps1` | Intune | `Microsoft.Graph.Authentication`, `Microsoft.Graph.DeviceManagement` | `DeviceManagementManagedDevices.Read.All` |
| 5 | `src/Graph/Export-GraphLicenseUtilizationReport.ps1` | Microsoft Graph | `Microsoft.Graph.Authentication`, `Microsoft.Graph.Identity.DirectoryManagement`, `Microsoft.Graph.Users` | `Organization.Read.All`, `Directory.Read.All`, `User.Read.All` |
| 6 | `src/Graph/Get-GraphAppCredentialExpirationReport.ps1` | Microsoft Graph | `Microsoft.Graph.Authentication`, `Microsoft.Graph.Applications` | `Application.Read.All` |
| 7 | `src/Exchange/Get-ExoMailboxForwardingAudit.ps1` | Exchange Online | `ExchangeOnlineManagement` | `Global Reader`, `Security Reader` ou `View-Only Recipients` |
| 8 | `src/Exchange/Export-ExoSharedMailboxPermissions.ps1` | Exchange Online | `ExchangeOnlineManagement` | `Global Reader` ou `View-Only Recipients` |
| 9 | `src/SharePoint-PnP/Export-SpoExternalSharingAudit.ps1` | SharePoint Online | `PnP.PowerShell` | `SharePoint Administrator` / `Global Reader` + `Sites.Read.All` |
| 10 | `src/SharePoint-PnP/Get-SpoSiteStorageAndOwnerReport.ps1` | SharePoint Online | `PnP.PowerShell` | `SharePoint Administrator` / `Global Reader` + `Sites.Read.All` |
| 11 | `src/Purview/Export-PurviewRetentionAndDlpSummary.ps1` | Microsoft Purview | `ExchangeOnlineManagement` (`Connect-IPPSSession`) | `Compliance Administrator`, `Security Reader` ou `Global Reader` |
| 12 | `src/Purview/Search-PurviewUnifiedAuditAdminActions.ps1` | Microsoft Purview | `ExchangeOnlineManagement` (`Search-UnifiedAuditLog`) | `View-Only Audit Logs` / `Audit Logs` ou `Global Reader` |

---

## Guia Rápido de Uso

### 1. Pré-requisitos e módulos

```powershell
# Instale apenas os módulos dos workloads que você utilizará
Install-Module -Name ExchangeOnlineManagement -Scope CurrentUser
Install-Module -Name PnP.PowerShell -Scope CurrentUser
Install-Module -Name Microsoft.Graph -Scope CurrentUser
```

### 2. Configuração local segura (gitignored)

Copie o template com placeholders oficiais Microsoft para um arquivo local **ignorado pelo Git**:

```powershell
Copy-Item -Path .\config\config.example.json -Destination .\config\config.local.json
```

Edite `config/config.local.json` apenas em sua estação local com os valores do seu ambiente (nunca faça commit deste arquivo). Exemplo de referência (`config/config.example.json`):

```json
{
  "tenantId": "00000000-0000-0000-0000-000000000000",
  "domain": "contoso.onmicrosoft.com",
  "adminUpn": "admin@contoso.onmicrosoft.com",
  "sharePointAdminUrl": "https://contoso-admin.sharepoint.com",
  "pnpClientId": "00000000-0000-0000-0000-000000000000",
  "outputPath": "./output"
}
```

### 3. Exemplos de execução

Carregue a configuração local e execute qualquer auditoria (teste sempre com `-WhatIf` primeiro):

```powershell
$cfg = Get-Content -LiteralPath .\config\config.local.json -Raw | ConvertFrom-Json

# Exchange Online — Auditoria de encaminhamentos externos
.\src\Exchange\Get-ExoMailboxForwardingAudit.ps1 `
    -UserPrincipalName $cfg.adminUpn `
    -OutputPath (Join-Path $cfg.outputPath 'exo-forwarding-audit.csv') `
    -OnlyExternal

# SharePoint Online — Auditoria de compartilhamento externo (PnP)
.\src\SharePoint-PnP\Export-SpoExternalSharingAudit.ps1 `
    -AdminUrl $cfg.sharePointAdminUrl `
    -ClientId $cfg.pnpClientId `
    -OutputPath (Join-Path $cfg.outputPath 'spo-external-sharing-audit.csv')

# Microsoft Purview — Ações administrativas no Unified Audit Log (JSON)
.\src\Purview\Search-PurviewUnifiedAuditAdminActions.ps1 `
    -UserPrincipalName $cfg.adminUpn `
    -StartDate (Get-Date).AddDays(-7) `
    -EndDate (Get-Date) `
    -OutputPath (Join-Path $cfg.outputPath 'purview-ual-admin-actions.json') `
    -WhatIf
```

---

## Boas Práticas de Governança MS-102

- **Least Privilege & PIM:** utilize papéis somente leitura (`Global Reader`, `Security Reader`, `View-Only Recipients`, `View-Only Audit Logs`) e, quando papéis elevados forem exigidos, ative-os sob demanda via **Microsoft Entra Privileged Identity Management (PIM)**.
- **Autenticação Moderna sem Secrets:** prefira autenticação interativa com MFA ou App Registration dedicado com certificados gerenciados fora do código-fonte. Nunca armazene `ClientSecret` em scripts ou arquivos JSON versionados.
- **Revisão Periódica:** integre as exportações de encaminhamento externo, permissões de Shared Mailboxes, `SharingCapability` no SharePoint e políticas DLP/Retenção do Purview à rotina trimestral de governança e revisão de acesso.
- **Higiene de Dados Exportados:** relatórios gerados em `./output/` podem conter UPNs, URLs de sites e logs de auditoria — trate-os como confidenciais e remova-os após a análise.

---

## Validação Automatizada

Antes de abrir qualquer Pull Request, valide a sintaxe AST do PowerShell 7 e a conformidade do Comment-Based Help de todos os scripts:

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-ToolkitSyntaxAndHelp.ps1
```

Além disso, o workflow `.github/workflows/gitleaks.yml` executa varredura automática com **Gitleaks v8.24.2** no histórico Git (`gitleaks git`) e no diretório de trabalho (`gitleaks dir`) em todo `push` e `pull_request`.

---

## Estrutura do Repositório

```text
m365-toolkit/
├── .github/workflows/gitleaks.yml
├── config/config.example.json
├── src/
│   ├── EntraID/
│   ├── Exchange/
│   ├── Graph/
│   ├── Intune/
│   ├── Purview/
│   └── SharePoint-PnP/
├── tests/Test-ToolkitSyntaxAndHelp.ps1
├── .gitattributes
├── .gitignore
├── CONTRIBUTING.md
├── LICENSE
├── README.md
└── SECURITY.md
```

## Licença

Distribuído sob a licença **MIT** — veja [LICENSE](LICENSE) para mais detalhes.

---

## Autor e Portfólio

Mantido por **Elliveltho Barbosa** — [github.com/elliveltho](https://github.com/elliveltho)

- **[m365-places-qr-checkin](https://github.com/elliveltho/m365-places-qr-checkin)** — Solução SPFx + PowerShell 7 para check-in híbrido no Microsoft Places via QR Code
- **[certifica-studio](https://github.com/elliveltho/certifica-studio)** — Engenharia de conteúdo educacional e laboratórios práticos para certificações Microsoft (MS-102, MD-102)
- **[infraestrutura-ia](https://github.com/elliveltho/infraestrutura-ia)** — Arquitetura de referência Zero Trust para operação de IA local multi-agente
