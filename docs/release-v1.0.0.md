# DevGuard Auditoria v1.0.0

Auditoria passiva de segurança, confiança e SEO para sites, em português,
inglês e espanhol, com relatório em linguagem simples e prompt de correção
pronto.

## Destaques

- Nova categoria **Confiança**: idade e registro do domínio (RDAP público),
  sinais de golpe no endereço, domínios de terceiros carregados, formulários
  de senha/pagamento e dados de loja (CNPJ, contato e troca/devolução).
- Histórico opcional do urlscan.io com a chave do próprio usuário: a chave
  não fica salva e nenhuma URL é enviada para scan público.
- Nota recalculada: Segurança 40%, Confiança 20%, SEO 25% e Boas práticas
  15%, mantendo o teto por gravidade (crítica 49, alta 74).
- Sinais com evidência, sem selo garantido de "site confiável": o que não
  pode ser confirmado aparece como "não verificado".
- Comparação antes/depois, PDF com marca, relatórios na pasta `relatorios/`
  no modo local e monitoramento semanal.
- Proteção forte contra SSRF, zero dependências, Node.js 20+, 36 testes.

## Como usar

No Windows, clique duas vezes em `iniciar.bat`. Em qualquer sistema:
`npm start` e abra http://localhost:3000.

Use somente em sites seus ou com autorização do dono.
