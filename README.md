# DevGuard Auditoria 🛡️


![DevGuard Auditoria](docs/social-preview.png)

![Licença MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-blue)
![Node.js 20+](https://img.shields.io/badge/node-%E2%89%A5%2020-3c873a)
![Zero dependências](https://img.shields.io/badge/depend%C3%AAncias-0-brightgreen)
![Idiomas](https://img.shields.io/badge/idiomas-PT%20%C2%B7%20EN%20%C2%B7%20ES-informational)

> ⚠️ **Use somente em sites seus ou com autorização do dono.** A ferramenta
> faz apenas leitura pública (GETs comuns), mas auditar o site de outra
> pessoa sem permissão pode ser ilegal no seu país.

Auditoria **passiva** de segurança, confiança e SEO para sites, com relatório em
linguagem simples e um **prompt de correção pronto** para colar numa IA de
código ou entregar para quem cuida do site.

**Idiomas: Português, English e Español** — interface, relatório, prompt,
PDF (impressão) e arquivo .md saem todos no idioma escolhido.

Projeto original de **DevFeraBoy </>** — feito para portfólio e para captação
de clientes de criação e correção de sites.

## O que ele verifica

**Segurança**
- HTTPS ativo, certificado SSL (validade e emissor) e versão do TLS
- HTTP redirecionando para HTTPS
- HSTS, CSP, proteção contra incorporação (clickjacking), `nosniff`,
  Referrer-Policy e Permissions-Policy
- Cookies sem `Secure`/`SameSite`, conteúdo misto e versão do servidor exposta
- Arquivos sensíveis expostos: `.env`, `.git/config`, `.DS_Store`, `backup.sql`
  (verifica só existência e assinatura — nunca baixa nem exibe o conteúdo)
- Reputação do domínio em blacklists públicas (Spamhaus DBL e SURBL);
  domínios compartilhados (vercel.app, github.io etc.) ficam "não verificado"
- Sinais passivos de invasão na página: iframes ocultos, scripts de
  mineração conhecidos, código ofuscado e redirecionamento para outro domínio
  (indicadores, não prova de invasão)

**Confiança e reputação** (sinais com evidência, sem selo garantido)
- Idade e registro do domínio pelo RDAP público; domínio compartilhado fica
  "não verificado"
- Sinais de golpe no endereço: encurtador, IP no lugar do nome, punycode,
  muitos subdomínios/hífens, marca conhecida fora do domínio oficial e cadeia
  longa de redirecionamentos
- Domínios de terceiros que a página carrega
- Formulários de senha/pagamento enviando para outro domínio ou sem HTTPS
- Para loja: CNPJ (com conferência dos dígitos), contato e política de
  troca/devolução visíveis
- Histórico público no urlscan.io, **somente** se você informar sua própria
  chave de API no campo opcional. A chave não fica salva e nada é enviado
  para scan público; só o histórico do domínio é consultado

**SEO**
- Título, meta description, link canônico, viewport, idioma, H1 único
- Prévia de compartilhamento (Open Graph), `robots.txt` e `sitemap.xml`
- Até 3 páginas internas ligadas pela página inicial (resposta, título,
  descrição e H1 de cada uma)

**Boas práticas**
- Tempo de resposta, compressão gzip/brotli, cache, charset, doctype,
  favicon e texto alternativo nas imagens
- Peso e recursos da página e acessibilidade básica (botões, links,
  campos e dimensões das imagens)
- Comparação **antes/depois** com a auditoria anterior do mesmo site:
  nota por categoria, itens corrigidos, novos e pendentes — também no PDF,
  que sai com a marca DevFeraBoy no topo

**Relatórios salvos no projeto:** no modo local, cada auditoria é gravada na
pasta `relatorios/` (um `.json` com os dados e um `.md` legível), e a lista de
monitoramento semanal também fica lá (`monitoramento.json`) — nada de
relatório guardado no navegador.

**E-mail para a empresa:** ao lado de copiar/baixar/imprimir, o botão
"E-mail para a empresa" prepara uma mensagem respeitosa e sem alarmismo com
os pontos encontrados, pronta para revisar, copiar ou abrir no seu e-mail —
útil para avisar a empresa do site auditado e oferecer a correção.

Cada item vem com **situação, por que importa e como corrigir**. Quando algo
não pode ser confirmado, o relatório diz **não verificado** em vez de inventar
resultado. A nota geral pondera Segurança 40%, Confiança 20%, SEO 25% e Boas práticas 15%.

## Segurança da própria ferramenta

Um analisador que recebe URL é alvo clássico de **SSRF**. Por isso o motor:

- Aceita somente `http`/`https` nas portas padrão (80/443), sem credenciais na URL
- Bloqueia localhost, redes privadas, link-local (incl. metadados de nuvem
  `169.254.169.254`), IPv6 local/mapeado e domínios internos
- Resolve o DNS, valida **todos** os IPs e **fixa o IP validado na conexão**
  (lookup customizado), impedindo troca de DNS entre validação e requisição
- Revalida cada redirecionamento (máx. 5), com timeout e limite de tamanho
- Não executa JavaScript do site analisado; só faz GETs comuns
- Exige confirmação de autorização e limita auditorias por IP; relatórios
  só são gravados no modo local, na pasta `relatorios/` do próprio projeto,
  e a API de relatórios recusa acesso fora de localhost
- **Zero dependências**: só Node.js ≥ 20. Menos código de terceiros, menos risco.

## Como rodar localmente

**Windows:** clique duas vezes em `iniciar.bat`. Ele confere se o Node.js
está instalado, sobe o servidor e abre o navegador em
http://localhost:3000. Para encerrar, feche a janela ou aperte Ctrl+C.

**Terminal (qualquer sistema):**

```bash
npm start        # http://localhost:3000
npm test         # testes de SSRF, nota, auditoria completa e endpoints
```

### Configuração (variáveis de ambiente)

| Variável | Padrão      | Para que serve |
|----------|-------------|----------------|
| `PORT`   | `3000`      | Porta do servidor local. |
| `HOST`   | `127.0.0.1` | Endereço em que o servidor escuta. O padrão aceita **só conexões do seu computador**. |

> **Não exponha na internet.** Esta ferramenta foi feita para uso local.
> Mudar `HOST` (por exemplo para `0.0.0.0`) deixa qualquer pessoa da rede
> rodar auditorias a partir da sua máquina. Se mesmo assim colocar atrás de
> um proxy reverso, o limite por IP só enxerga o IP do proxy (o cabeçalho
> `x-forwarded-for` não é confiado de propósito, pois pode ser falsificado),
> então combine com um limitador na frente. Os relatórios salvos e o
> monitoramento só funcionam em `localhost`.

## Estrutura do projeto

```
public/       interface (única parte servida como arquivo público)
handlers/     endpoints locais de auditoria e relatórios (/api/audit e /api/reports)
lib/          motor de auditoria, idiomas e relatórios
relatorios/   relatórios salvos no modo local (não vão para o Git)
test/         testes automatizados (npm test)
server.js     servidor local (npm start ou iniciar.bat)
```

Os testes rodam automaticamente no GitHub Actions a cada push
(Node 20 e 22). Veja [CONTRIBUTING.md](CONTRIBUTING.md) para contribuir,
[SECURITY.md](SECURITY.md) para relatar vulnerabilidades e
[CHANGELOG.md](CHANGELOG.md) para o histórico de versões.

## Como a nota é calculada

A nota geral (0–100) junta Segurança (40%), Confiança (20%), SEO (25%) e Boas práticas (15%).
**A gravidade pesa:** uma falha **crítica** (por exemplo `.env` exposto ou site
sem HTTPS) limita a nota geral e a de Segurança a **49**; uma falha **alta**
limita a **74**. Assim, um problema grave nunca fica escondido atrás de várias
aprovações pequenas, e o relatório mostra um aviso explicando o limite.
Itens "não verificado" não entram na conta.

## Como a interface ajuda

- Passe o mouse (ou use Tab) sobre qualquer botão para ver uma **dica** do que ele faz.
- Passe o mouse sobre um item do relatório para **copiar só a correção** ou o item inteiro.
- Trocar o idioma de um resultado recente só **traduz** o relatório: não lê o site
  de novo e não gasta o limite de auditorias.
- Funciona com teclado, respeita "reduzir movimento" e tem tema claro e escuro.

## O que a ferramenta envia

Tudo parte do **seu computador**. Para auditar um site, ela:

- faz GETs comuns à página, ao `robots.txt` e ao `sitemap.xml`;
- tenta abrir `/.env`, `/.git/config`, `/.DS_Store` e `/backup.sql` **só para saber
  se existem** (o conteúdo não é baixado nem exibido). Esses acessos podem aparecer
  nos registros e disparar alertas do site auditado, outro motivo para auditar
  apenas sites seus ou autorizados;
- consulta listas públicas de reputação (Spamhaus DBL e SURBL) por DNS, o que
  informa o domínio auditado ao seu resolvedor de DNS e a essas listas;
- consulta o registro público do domínio (RDAP, via rdap.org), informando o
  domínio auditado a esse serviço;
- somente se você colar sua chave do urlscan.io, consulta o histórico público
  do domínio nesse serviço. A chave vai no cabeçalho da consulta, não é salva
  em relatório nem em arquivo, e nenhuma URL é submetida a scan.

Nada é enviado a servidores do projeto: ele não tem servidor próprio.

## Limites honestos

- Não é um teste de invasão (pentest) e não tenta explorar falhas.
- Não garante que um site esteja "100% seguro" — nenhum scanner sério promete isso.
- Confiança é sinal, não selo: loja nova e honesta pode parecer suspeita e
  golpe bem feito pode parecer limpo. CNPJ presente não comprova idoneidade.
- O item "Versão do TLS" só mostra a versão que o seu Node negociou; não prova que o
  servidor recusa versões antigas (TLS 1.0/1.1).
- Cada auditoria tem prazo total (cerca de 45 s). O que não terminar nesse prazo
  aparece como "não verificado", nunca como aprovado.
- Use somente em sites seus ou com autorização do dono.

## Roadmap

- [ ] Performance real (PageSpeed Insights) e acessibilidade
- [ ] Relatório em PDF com a marca do negócio auditado
- [ ] Aviso automático (e-mail) de certificado vencendo e queda de nota
- [ ] Comparação antes/depois compartilhável (a nota já compara com a auditoria anterior)

## Licença

MIT — veja [LICENSE](LICENSE).
