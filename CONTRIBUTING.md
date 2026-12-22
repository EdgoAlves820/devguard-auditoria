# Contribuindo

Obrigado pelo interesse no DevGuard Auditoria!

## Como rodar

Requer Node.js 20 ou mais novo. Não há dependências para instalar.

```bash
npm start   # http://localhost:3000
npm test    # testes automatizados
```

No Windows, também dá para clicar duas vezes em `iniciar.bat`.

## Antes de enviar uma alteração

1. Rode `npm test` e confirme que todos os testes passam.
2. Se mudar comportamento, adicione ou ajuste um teste em `test/audit.test.js`.
3. Mantenha o projeto sem dependências externas.
4. Nunca enfraqueça as proteções contra SSRF de `lib/audit.js` — elas são o
   coração da ferramenta. Mudanças ali precisam de testes novos.
5. Textos da interface e do relatório existem em português, inglês e
   espanhol: ao adicionar um texto, traduza nos três idiomas.
