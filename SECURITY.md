# Política de Segurança

## Compromisso de Segurança e Zero-Leak

O **m365-toolkit** foi projetado para auditoria e governança **estritamente read-only** em ambientes Microsoft 365, seguindo boas práticas de **menor privilégio** e **proteção contra vazamento de dados (Zero-Leak)**.

### Diretrizes Obrigatórias

- **Nenhum segredo no repositório:** é proibido versionar `ClientSecret`, senhas, tokens, certificados (`.pfx`, `.cer`, `.key`, `.p12`), `TenantId` real, `ClientId` real, domínios de clientes ou relatórios exportados (`.csv`, `.xlsx`, `.log`).
- **Placeholders oficiais Microsoft:** exemplos, testes e documentação devem utilizar exclusivamente valores fictícios (`contoso.onmicrosoft.com`, `https://contoso-admin.sharepoint.com`, `admin@contoso.onmicrosoft.com`, `00000000-0000-0000-0000-000000000000`).
- **Isolamento local:** copie `config/config.example.json` para `config/config.local.json` (ignorado pelo `.gitignore`) e grave exportações em `./output/` (também ignorado pelo Git).
- **Varredura contínua:** todo push e pull request passa automaticamente por verificação com **Gitleaks** via GitHub Actions (`.github/workflows/gitleaks.yml`).

## Versões Suportadas

| Versão | Suporte |
| :--- | :--- |
| `main` (PowerShell 7.0+) | Suporte ativo |

## Como Reportar uma Vulnerabilidade

Caso identifique uma falha de segurança, exposição acidental de credenciais ou risco de escalonamento de privilégio:

1. **Não** abra uma issue pública contendo detalhes sensíveis, tokens ou dados de tenant.
2. Utilize o recurso **GitHub Security Advisories** (Report a vulnerability) neste repositório.
3. Inclua:
   - Descrição objetiva do problema e impacto potencial;
   - Caminho do arquivo/script afetado;
   - Passos mínimos para reprodução usando placeholders `contoso.onmicrosoft.com`;
   - Sugestão de mitigação, se disponível.

Responderemos com triagem técnica e plano de correção no menor prazo possível.
