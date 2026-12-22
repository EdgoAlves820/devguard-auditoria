# Changelog

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/).

## [1.0.0]

Primeiro lançamento público do DevGuard Auditoria.

### Adicionado
- Auditoria passiva de **Segurança**, **Confiança**, **SEO** e **Boas práticas**,
  em português, inglês e espanhol, com relatório em linguagem simples.
- Nota ponderada com teto por gravidade: falha crítica limita a 49 e falha
  alta a 74, para nenhum problema grave ficar escondido atrás da média.
- Segurança: HTTPS/certificado/TLS, cabeçalhos, cookies, conteúdo misto,
  arquivos sensíveis expostos, reputação em blacklists públicas e sinais
  passivos de invasão.
- Confiança: idade e registro do domínio (RDAP), sinais de golpe no endereço,
  domínios de terceiros, formulários de senha/pagamento, dados de loja
  (CNPJ, contato e troca/devolução) e histórico opcional do urlscan.io com a
  chave do próprio usuário, sem enviar nada para scan público.
- SEO e boas práticas: título, descrição, canônico, Open Graph, robots.txt,
  sitemap.xml, até 3 páginas internas, peso/recursos e acessibilidade básica.
- Comparação antes/depois, PDF com marca, prompt de correção pronto,
  relatórios salvos na pasta `relatorios/` no modo local, monitoramento
  semanal e botão que prepara e-mail respeitoso para a empresa auditada.
- Proteção forte contra SSRF, zero dependências e 36 testes automatizados.
