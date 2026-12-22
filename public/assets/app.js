'use strict';

const $ = (selector) => document.querySelector(selector);

// Armazenamento que nunca derruba a página (alguns navegadores bloqueiam o localStorage).
const store = {
  get(key) { try { return window.localStorage.getItem(key); } catch { return null; } },
  set(key, value) { try { window.localStorage.setItem(key, value); } catch { /* segue sem lembrar */ } },
};
// Rolagem suave só para quem não pediu menos movimento.
const motion = () => (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth');

const UI = {
  pt: {
    skip: 'Pular para a auditoria', brandAudit: 'Auditoria', navHow: 'Como funciona',
    tipAnalyze: 'Faz a leitura passiva do site — nada é explorado nem alterado',
    tipTheme: 'Alternar entre tema claro e escuro',
    tipLang: 'Trocar o idioma da tela e do relatório',
    tipCopyPrompt: 'Copia o prompt para colar na sua IA de código',
    tipDownloadMd: 'Baixa o relatório como arquivo .md',
    tipPrint: 'Abre a impressão — escolha “Salvar como PDF”',
    tipCompany: 'Cria uma mensagem respeitosa para enviar à empresa',
    tipWatch: 'Lembra você de reanalisar este site toda semana',
    tipCopyMessage: 'Copia o assunto e a mensagem',
    tipOpenMail: 'Abre seu programa de e-mail com a mensagem pronta',
    tipOpen: 'Abrir este relatório salvo',
    tipReanalyze: 'Preenche o formulário para analisar este site de novo',
    tipRemove: 'Apagar este relatório do projeto',
    tipCopyFix: 'Copia só o passo “Como corrigir” deste item',
    tipCopyItem: 'Copia o título, a situação e a correção deste item',
    copyFix: 'Copiar correção', copyItem: 'Copiar item', copied: 'Copiado ✓',
    toastCopied: 'Copiado para a área de transferência.',
    toastCopyFail: 'Não foi possível copiar. Selecione o texto e use Ctrl+C.',
    errTimeout: 'A auditoria demorou demais. Tente de novo em instantes.',
    scoreCapped: (limit) => `Nota limitada a ${limit}: existe uma falha grave, e ela pesa mais do que a média dos outros itens.`,
    compareTitle: 'Antes e depois',
    compareSub: (date) => `Comparado com a auditoria anterior, de ${date}.`,
    compareFixed: 'Corrigidos', compareNew: 'Novos problemas', compareStill: 'Continuam pendentes',
    compareNone: 'Nenhum item nesta lista.', overall: 'Nota geral',
    navWhat: 'O que analisa', navLimits: 'Limites', language: 'Idioma', theme: 'Tema',
    eyebrow: 'Auditoria passiva · gratuita · sem cadastro',
    heroTitleA: 'Descubra as falhas do seu site', heroTitleB: 'antes que virem problema.',
    heroSub: 'Segurança, confiança, SEO e boas práticas em um relatório em português simples — com um prompt pronto para corrigir cada problema. Sem atacar o site de ninguém: só leitura pública, como um visitante comum.',
    urlLabel: 'Endereço do site', analyze: 'Analisar site', analyzing: 'Analisando…',
    consent: 'Confirmo que o site é meu ou que tenho autorização para auditá-lo.',
    storageNote: 'Os relatórios ficam salvos na pasta relatorios/ do projeto, no seu computador.',
    storageNoteOnline: 'Modo online: baixe o relatório em .md ou PDF, pois aqui nada fica salvo.',
    savedReports: 'Relatórios salvos no projeto', savedReportsHint: 'pasta relatorios/',
    monitored: 'Sites monitorados', monitoredHint: 'Reanálise semanal, lembrada neste projeto',
    resultEyebrow: 'Resultado da auditoria',
    filterAll: 'Todos', filterFail: 'Problemas', filterWarn: 'Atenção',
    filterPass: 'Aprovados', filterUnknown: 'Não verificados',
    promptTitle: 'Prompt de correção pronto',
    promptSub: 'Copie e cole na sua IA de código favorita — ou entregue para quem cuida do seu site.',
    copyPrompt: 'Copiar prompt', downloadMd: 'Baixar .md', printPdf: 'Imprimir / PDF',
    companyEmail: 'E-mail para a empresa',
    companyTitle: 'Mensagem para a empresa do site',
    companySub: 'Texto respeitoso e sem alarmismo, pronto para enviar se você encontrou algo irregular. Revise antes de enviar e só mande para o contato oficial da empresa.',
    companyEmailLabel: 'E-mail da empresa (opcional)', companySubjectLabel: 'Assunto',
    companyBodyLabel: 'Mensagem', copyMessage: 'Copiar mensagem', openMail: 'Abrir no meu e-mail',
    ctaTitle: 'Quer que eu corrija ou recrie seu site?', ctaTextA: 'Site profissional a partir de',
    ctaTextB: ', com entrega em até 7 dias após o briefing e o envio completo dos materiais.',
    ctaEmail: 'Enviar e-mail: devferaboy@proton.me', ctaModels: 'Ver modelos de sites',
    howEyebrow: 'Como funciona', howTitle: 'Três passos, sem complicação',
    step1Title: 'Informe o endereço', step1Text: 'Digite o site que é seu ou que você tem autorização para auditar.',
    step2Title: 'Leitura passiva', step2Text: 'A ferramenta lê a página pública e os cabeçalhos de resposta, como um navegador comum. Nada é explorado ou alterado.',
    step3Title: 'Relatório + correção', step3Text: 'Você recebe nota, explicação em linguagem simples e um prompt pronto para corrigir cada item.',
    coverageEyebrow: 'Cobertura', coverageTitle: 'O que a auditoria verifica',
    catSecurity: 'Segurança', catTrust: 'Confiança', catPractices: 'Boas práticas',
    coverageTrust: 'Idade e registro do domínio, sinais de golpe no endereço, domínios de terceiros carregados, formulários de senha/pagamento, dados de loja (CNPJ, contato e troca) e histórico opcional no urlscan.io. Sinais com evidência, sem selo garantido.',
    urlscanSummary: 'Histórico no urlscan.io (opcional)', urlscanLabel: 'Sua chave de API do urlscan.io',
    urlscanHint: 'A chave é usada só nesta análise, não fica salva e nada é enviado para scan público: só consultamos o histórico do domínio.',
    coverageSecurity: 'HTTPS e certificado SSL, HSTS, CSP, proteção contra incorporação, cookies, conteúdo misto, arquivos sensíveis expostos como .env e .git, reputação do domínio em blacklists públicas e sinais de invasão na página.',
    coverageSeo: 'Título, descrição, link canônico, adaptação para celular, prévia do WhatsApp, robots.txt e sitemap.xml.',
    coveragePractices: 'Tempo de resposta, compressão, cache, favicon, codificação e texto alternativo nas imagens.',
    limitsEyebrow: 'Transparência', limitsTitle: 'O que esta ferramenta não faz',
    limit1: 'Não é um teste de invasão (pentest) e não tenta explorar falhas.',
    limit2: 'Não garante que um site esteja “100% seguro” — nenhum scanner sério promete isso.',
    limit3a: 'Quando algo não pode ser confirmado, o relatório diz', limit3b: 'não verificado',
    limit3c: ', em vez de inventar resultado.',
    limit4: 'Use somente em sites seus ou com autorização do dono.',
    footerA: 'projeto original de DevFeraBoy',
    footerB: 'Auditoria passiva de segurança e SEO. No modo local, os relatórios ficam na pasta relatorios/ do projeto.',
    docTitle: 'DevGuard Auditoria — segurança e SEO do seu site',
    categories: { security: 'Segurança', trust: 'Confiança', seo: 'SEO', practices: 'Boas práticas' },
    status: { pass: 'Aprovado', warn: 'Atenção', fail: 'Problema', unknown: 'Não verificado' },
    severity: { critica: 'Crítica', alta: 'Alta', media: 'Média', baixa: 'Baixa' },
    severityLabel: 'Gravidade', situation: 'Situação', why: 'Por que importa', howFix: 'Como corrigir',
    noItems: 'Nenhum item nesta categoria.',
    counts: (c) => [`${c.fail} problema(s)`, `${c.warn} atenção`, `${c.pass} aprovado(s)`, `${c.unknown} não verificado(s)`],
    grade: (s) => s === null ? 'Auditoria inconclusiva — o site bloqueou a leitura automática.'
      : s >= 90 ? 'Excelente — site bem protegido e bem apresentado.'
      : s >= 75 ? 'Bom — poucos ajustes para ficar redondo.'
      : s >= 55 ? 'Regular — há problemas importantes para corrigir.'
      : s >= 35 ? 'Fraco — corrija os itens críticos primeiro.'
      : 'Crítico — o site precisa de atenção urgente.',
    auditOn: 'Auditoria em', serverAnswered: 'servidor respondeu', took: 'levou',
    savedIn: (f) => `Relatório salvo em relatorios/${f}`,
    notSaved: 'Relatório não salvo (modo online): baixe o .md ou o PDF.',
    sameScore: (s) => `Mesma nota da auditoria anterior (${s}/100).`,
    scoreUp: (d, s) => `▲ Subiu ${d} ponto(s) desde a auditoria anterior (${s}/100).`,
    scoreDown: (d, s) => `▼ Caiu ${d} ponto(s) desde a auditoria anterior (${s}/100).`,
    watch: 'Monitorar este site semanalmente', watching: 'Monitorando semanalmente ✓ (clique para parar)',
    reanalyze: 'Reanalisar', remove: 'Remover', open: 'Abrir', inconclusive: 'inconclusivo',
    dueNow: 'Reanálise vencida — hora de conferir de novo',
    nextOn: (d) => `Próxima reanálise em ${d}`,
    progress: ['Conectando ao site…', 'Verificando HTTPS e certificado…', 'Lendo cabeçalhos de segurança…',
      'Procurando arquivos sensíveis expostos…', 'Analisando SEO e boas práticas…', 'Montando seu relatório…'],
    errUrl: 'Digite o endereço do site para analisar.',
    errConsent: 'Confirme que o site é seu ou que você tem autorização para auditá-lo.',
    errGeneric: 'Não foi possível concluir a auditoria agora.',
    copiedPrompt: 'Prompt copiado. É só colar na sua IA de código.',
    copiedMessage: 'Mensagem copiada. Revise e envie para o contato oficial da empresa.',
    companySubject: (host) => `Observação sobre o site ${host} — pontos de segurança e SEO`,
    companyBody: (host, score, items) => [
      'Olá, equipe responsável pelo site, tudo bem?',
      '',
      `Meu nome é DevFeraBoy e trabalho com criação e correção de sites. Fiz uma verificação pública e passiva do site ${host} — apenas leitura da página e dos cabeçalhos, sem tentar acessar nenhuma área restrita — e encontrei alguns pontos que merecem atenção${score !== null ? ` (nota geral da auditoria: ${score}/100)` : ''}:`,
      '',
      ...items.map((item) => `- ${item}`),
      '',
      'Isso não significa necessariamente que o site foi invadido, mas são itens que podem afetar a confiança dos visitantes, o posicionamento no Google e a segurança de quem usa o site.',
      '',
      'Se fizer sentido para vocês, posso enviar o relatório completo, sem custo, e também posso corrigir os pontos ou recriar o site, se preferirem. Trabalho com páginas profissionais a partir de R$ 499, com entrega em até 7 dias após o briefing e o envio completo dos materiais.',
      '',
      'Se este assunto não for do seu interesse, é só ignorar esta mensagem — sem problema algum.',
      '',
      'Atenciosamente,',
      'DevFeraBoy',
      'devferaboy@proton.me',
      'https://devferaboy.vercel.app',
    ].join('\n'),
    companyBodyClean: (host, score) => [
      'Olá, equipe responsável pelo site, tudo bem?',
      '',
      `Meu nome é DevFeraBoy e trabalho com criação e correção de sites. Fiz uma verificação pública e passiva do site ${host} e não encontrei problemas graves${score !== null ? ` (nota geral da auditoria: ${score}/100)` : ''}. Parabéns pelo cuidado com o site!`,
      '',
      'Se um dia precisarem de uma página nova, reformulação ou manutenção, fico à disposição. Trabalho com páginas profissionais a partir de R$ 499, com entrega em até 7 dias após o briefing e o envio completo dos materiais.',
      '',
      'Se este assunto não for do seu interesse, é só ignorar esta mensagem — sem problema algum.',
      '',
      'Atenciosamente,',
      'DevFeraBoy',
      'devferaboy@proton.me',
      'https://devferaboy.vercel.app',
    ].join('\n'),
  },
  en: {
    skip: 'Skip to the audit', brandAudit: 'Audit', navHow: 'How it works',
    tipAnalyze: 'Runs a passive read of the site — nothing is exploited or changed',
    tipTheme: 'Switch between light and dark theme',
    tipLang: 'Change the language of the screen and the report',
    tipCopyPrompt: 'Copies the prompt so you can paste it into your coding AI',
    tipDownloadMd: 'Downloads the report as a .md file',
    tipPrint: 'Opens printing — choose “Save as PDF”',
    tipCompany: 'Creates a respectful message to send to the company',
    tipWatch: 'Reminds you to re-check this site every week',
    tipCopyMessage: 'Copies the subject and the message',
    tipOpenMail: 'Opens your email app with the message ready',
    tipOpen: 'Open this saved report',
    tipReanalyze: 'Fills in the form to analyze this site again',
    tipRemove: 'Delete this report from the project',
    tipCopyFix: 'Copies only the “How to fix” step of this item',
    tipCopyItem: 'Copies the title, the situation and the fix of this item',
    copyFix: 'Copy fix', copyItem: 'Copy item', copied: 'Copied ✓',
    toastCopied: 'Copied to the clipboard.',
    toastCopyFail: 'Could not copy. Select the text and press Ctrl+C.',
    errTimeout: 'The audit took too long. Please try again in a moment.',
    scoreCapped: (limit) => `Score capped at ${limit}: there is a serious issue, and it weighs more than the average of the other items.`,
    compareTitle: 'Before and after',
    compareSub: (date) => `Compared with the previous audit, from ${date}.`,
    compareFixed: 'Fixed', compareNew: 'New problems', compareStill: 'Still pending',
    compareNone: 'No items in this list.', overall: 'Overall score',
    navWhat: 'What it checks', navLimits: 'Limits', language: 'Language', theme: 'Theme',
    eyebrow: 'Passive audit · free · no sign-up',
    heroTitleA: 'Find your website’s flaws', heroTitleB: 'before they become a problem.',
    heroSub: 'Security, trust, SEO and best practices in a plain-language report — with a ready-made prompt to fix every issue. No attacking anyone’s website: public reading only, like a regular visitor.',
    urlLabel: 'Website address', analyze: 'Analyze website', analyzing: 'Analyzing…',
    consent: 'I confirm this website is mine or that I have permission to audit it.',
    storageNote: 'Reports are saved in the project’s relatorios/ folder, on your computer.',
    storageNoteOnline: 'Online mode: download the report as .md or PDF, as nothing is stored here.',
    savedReports: 'Reports saved in the project', savedReportsHint: 'relatorios/ folder',
    monitored: 'Monitored websites', monitoredHint: 'Weekly re-check, remembered in this project',
    resultEyebrow: 'Audit result',
    filterAll: 'All', filterFail: 'Problems', filterWarn: 'Warnings',
    filterPass: 'Passed', filterUnknown: 'Not verified',
    promptTitle: 'Ready-made fix prompt',
    promptSub: 'Copy and paste it into your favorite coding AI — or hand it to whoever maintains your website.',
    copyPrompt: 'Copy prompt', downloadMd: 'Download .md', printPdf: 'Print / PDF',
    companyEmail: 'Email the company',
    companyTitle: 'Message to the website’s company',
    companySub: 'A respectful, non-alarmist text, ready to send if you found something irregular. Review it before sending and only send it to the company’s official contact.',
    companyEmailLabel: 'Company email (optional)', companySubjectLabel: 'Subject',
    companyBodyLabel: 'Message', copyMessage: 'Copy message', openMail: 'Open in my email app',
    ctaTitle: 'Want me to fix or rebuild your website?', ctaTextA: 'Professional websites from',
    ctaTextB: ', delivered within 7 days after the briefing and complete materials.',
    ctaEmail: 'Email me: devferaboy@proton.me', ctaModels: 'See website models',
    howEyebrow: 'How it works', howTitle: 'Three steps, no hassle',
    step1Title: 'Enter the address', step1Text: 'Type the website that is yours or that you have permission to audit.',
    step2Title: 'Passive reading', step2Text: 'The tool reads the public page and response headers, like a regular browser. Nothing is exploited or changed.',
    step3Title: 'Report + fixes', step3Text: 'You get a score, a plain-language explanation and a ready-made prompt to fix every item.',
    coverageEyebrow: 'Coverage', coverageTitle: 'What the audit checks',
    catSecurity: 'Security', catTrust: 'Trust', catPractices: 'Best practices',
    coverageTrust: 'Domain age and registration, scam signs in the address, third-party domains loaded, password/payment forms, store details (tax ID, contact and returns) and optional urlscan.io history. Evidence-based signs, no guaranteed seal.',
    urlscanSummary: 'urlscan.io history (optional)', urlscanLabel: 'Your urlscan.io API key',
    urlscanHint: 'The key is used only for this analysis, is not stored, and nothing is submitted to a public scan: we only check the domain history.',
    coverageSecurity: 'HTTPS and SSL certificate, HSTS, CSP, clickjacking protection, cookies, mixed content, exposed sensitive files such as .env and .git, domain reputation on public blacklists and signs of compromise on the page.',
    coverageSeo: 'Title, description, canonical link, mobile readiness, WhatsApp preview, robots.txt and sitemap.xml.',
    coveragePractices: 'Response time, compression, cache, favicon, encoding and image alt text.',
    limitsEyebrow: 'Transparency', limitsTitle: 'What this tool does not do',
    limit1: 'It is not a penetration test and does not try to exploit flaws.',
    limit2: 'It does not guarantee a website is “100% secure” — no serious scanner promises that.',
    limit3a: 'When something cannot be confirmed, the report says', limit3b: 'not verified',
    limit3c: ', instead of inventing a result.',
    limit4: 'Only use it on your own websites or with the owner’s permission.',
    footerA: 'an original project by DevFeraBoy',
    footerB: 'Passive security and SEO audit. In local mode, reports are kept in the project’s relatorios/ folder.',
    docTitle: 'DevGuard Audit — your website’s security and SEO',
    categories: { security: 'Security', trust: 'Trust', seo: 'SEO', practices: 'Best practices' },
    status: { pass: 'Passed', warn: 'Warning', fail: 'Problem', unknown: 'Not verified' },
    severity: { critica: 'Critical', alta: 'High', media: 'Medium', baixa: 'Low' },
    severityLabel: 'Severity', situation: 'Situation', why: 'Why it matters', howFix: 'How to fix',
    noItems: 'No items in this category.',
    counts: (c) => [`${c.fail} problem(s)`, `${c.warn} warning(s)`, `${c.pass} passed`, `${c.unknown} not verified`],
    grade: (s) => s === null ? 'Inconclusive audit — the website blocked automated reading.'
      : s >= 90 ? 'Excellent — well protected and well presented.'
      : s >= 75 ? 'Good — just a few adjustments to make it solid.'
      : s >= 55 ? 'Fair — there are important problems to fix.'
      : s >= 35 ? 'Weak — fix the critical items first.'
      : 'Critical — this website needs urgent attention.',
    auditOn: 'Audited on', serverAnswered: 'server responded', took: 'took',
    savedIn: (f) => `Report saved to relatorios/${f}`,
    notSaved: 'Report not saved (online mode): download the .md or PDF.',
    sameScore: (s) => `Same score as the previous audit (${s}/100).`,
    scoreUp: (d, s) => `▲ Up ${d} point(s) since the previous audit (${s}/100).`,
    scoreDown: (d, s) => `▼ Down ${d} point(s) since the previous audit (${s}/100).`,
    watch: 'Monitor this website weekly', watching: 'Monitoring weekly ✓ (click to stop)',
    reanalyze: 'Re-analyze', remove: 'Remove', open: 'Open', inconclusive: 'inconclusive',
    dueNow: 'Re-check overdue — time to look again',
    nextOn: (d) => `Next re-check on ${d}`,
    progress: ['Connecting to the website…', 'Checking HTTPS and certificate…', 'Reading security headers…',
      'Looking for exposed sensitive files…', 'Analyzing SEO and best practices…', 'Building your report…'],
    errUrl: 'Enter the website address to analyze.',
    errConsent: 'Confirm this website is yours or that you have permission to audit it.',
    errGeneric: 'The audit could not be completed right now.',
    copiedPrompt: 'Prompt copied. Just paste it into your coding AI.',
    copiedMessage: 'Message copied. Review it and send it to the company’s official contact.',
    companySubject: (host) => `A note about ${host} — security and SEO points`,
    companyBody: (host, score, items) => [
      'Hello to the team behind this website,',
      '',
      `My name is DevFeraBoy and I build and fix websites. I ran a public, passive check on ${host} — only reading the page and its headers, without trying to access any restricted area — and found a few points worth your attention${score !== null ? ` (overall audit score: ${score}/100)` : ''}:`,
      '',
      ...items.map((item) => `- ${item}`),
      '',
      'This does not necessarily mean the website was hacked, but these items can affect visitor trust, Google rankings and the safety of people using the site.',
      '',
      'If it makes sense for you, I can send the full report at no cost, and I can also fix these points or rebuild the website if you prefer. I build professional pages from R$ 499, delivered within 7 days after the briefing and complete materials.',
      '',
      'If this is not of interest, please just ignore this message — no problem at all.',
      '',
      'Best regards,',
      'DevFeraBoy',
      'devferaboy@proton.me',
      'https://devferaboy.vercel.app',
    ].join('\n'),
    companyBodyClean: (host, score) => [
      'Hello to the team behind this website,',
      '',
      `My name is DevFeraBoy and I build and fix websites. I ran a public, passive check on ${host} and found no serious problems${score !== null ? ` (overall audit score: ${score}/100)` : ''}. Congratulations on taking good care of the site!`,
      '',
      'If you ever need a new page, a redesign or maintenance, I would be glad to help. I build professional pages from R$ 499, delivered within 7 days after the briefing and complete materials.',
      '',
      'If this is not of interest, please just ignore this message — no problem at all.',
      '',
      'Best regards,',
      'DevFeraBoy',
      'devferaboy@proton.me',
      'https://devferaboy.vercel.app',
    ].join('\n'),
  },
  es: {
    skip: 'Saltar a la auditoría', brandAudit: 'Auditoría', navHow: 'Cómo funciona',
    tipAnalyze: 'Hace una lectura pasiva del sitio — nada se explota ni se modifica',
    tipTheme: 'Alternar entre tema claro y oscuro',
    tipLang: 'Cambiar el idioma de la pantalla y del informe',
    tipCopyPrompt: 'Copia el prompt para pegarlo en tu IA de código',
    tipDownloadMd: 'Descarga el informe como archivo .md',
    tipPrint: 'Abre la impresión — elige “Guardar como PDF”',
    tipCompany: 'Crea un mensaje respetuoso para enviar a la empresa',
    tipWatch: 'Te recuerda volver a revisar este sitio cada semana',
    tipCopyMessage: 'Copia el asunto y el mensaje',
    tipOpenMail: 'Abre tu programa de correo con el mensaje listo',
    tipOpen: 'Abrir este informe guardado',
    tipReanalyze: 'Rellena el formulario para analizar este sitio otra vez',
    tipRemove: 'Eliminar este informe del proyecto',
    tipCopyFix: 'Copia solo el paso “Cómo corregir” de este elemento',
    tipCopyItem: 'Copia el título, la situación y la corrección de este elemento',
    copyFix: 'Copiar corrección', copyItem: 'Copiar elemento', copied: 'Copiado ✓',
    toastCopied: 'Copiado al portapapeles.',
    toastCopyFail: 'No se pudo copiar. Selecciona el texto y usa Ctrl+C.',
    errTimeout: 'La auditoría tardó demasiado. Inténtalo de nuevo en un momento.',
    scoreCapped: (limit) => `Nota limitada a ${limit}: hay una falla grave, y pesa más que el promedio de los demás elementos.`,
    compareTitle: 'Antes y después',
    compareSub: (date) => `Comparado con la auditoría anterior, del ${date}.`,
    compareFixed: 'Corregidos', compareNew: 'Nuevos problemas', compareStill: 'Siguen pendientes',
    compareNone: 'Ningún elemento en esta lista.', overall: 'Nota general',
    navWhat: 'Qué analiza', navLimits: 'Límites', language: 'Idioma', theme: 'Tema',
    eyebrow: 'Auditoría pasiva · gratuita · sin registro',
    heroTitleA: 'Descubre las fallas de tu sitio', heroTitleB: 'antes de que se vuelvan un problema.',
    heroSub: 'Seguridad, confianza, SEO y buenas prácticas en un informe en lenguaje simple — con un prompt listo para corregir cada problema. Sin atacar el sitio de nadie: solo lectura pública, como un visitante común.',
    urlLabel: 'Dirección del sitio', analyze: 'Analizar sitio', analyzing: 'Analizando…',
    consent: 'Confirmo que el sitio es mío o que tengo autorización para auditarlo.',
    storageNote: 'Los informes se guardan en la carpeta relatorios/ del proyecto, en tu computadora.',
    storageNoteOnline: 'Modo en línea: descarga el informe en .md o PDF, porque aquí nada queda guardado.',
    savedReports: 'Informes guardados en el proyecto', savedReportsHint: 'carpeta relatorios/',
    monitored: 'Sitios monitoreados', monitoredHint: 'Reanálisis semanal, recordado en este proyecto',
    resultEyebrow: 'Resultado de la auditoría',
    filterAll: 'Todos', filterFail: 'Problemas', filterWarn: 'Atención',
    filterPass: 'Aprobados', filterUnknown: 'No verificados',
    promptTitle: 'Prompt de corrección listo',
    promptSub: 'Cópialo y pégalo en tu IA de código favorita — o entrégalo a quien cuida tu sitio.',
    copyPrompt: 'Copiar prompt', downloadMd: 'Descargar .md', printPdf: 'Imprimir / PDF',
    companyEmail: 'Correo a la empresa',
    companyTitle: 'Mensaje para la empresa del sitio',
    companySub: 'Texto respetuoso y sin alarmismo, listo para enviar si encontraste algo irregular. Revísalo antes de enviar y mándalo solo al contacto oficial de la empresa.',
    companyEmailLabel: 'Correo de la empresa (opcional)', companySubjectLabel: 'Asunto',
    companyBodyLabel: 'Mensaje', copyMessage: 'Copiar mensaje', openMail: 'Abrir en mi correo',
    ctaTitle: '¿Quieres que corrija o recree tu sitio?', ctaTextA: 'Sitio profesional desde',
    ctaTextB: ', con entrega en hasta 7 días después del briefing y el envío completo de los materiales.',
    ctaEmail: 'Enviar correo: devferaboy@proton.me', ctaModels: 'Ver modelos de sitios',
    howEyebrow: 'Cómo funciona', howTitle: 'Tres pasos, sin complicaciones',
    step1Title: 'Indica la dirección', step1Text: 'Escribe el sitio que es tuyo o que tienes autorización para auditar.',
    step2Title: 'Lectura pasiva', step2Text: 'La herramienta lee la página pública y los encabezados de respuesta, como un navegador común. Nada se explota ni se altera.',
    step3Title: 'Informe + corrección', step3Text: 'Recibes nota, explicación en lenguaje simple y un prompt listo para corregir cada punto.',
    coverageEyebrow: 'Cobertura', coverageTitle: 'Qué verifica la auditoría',
    catSecurity: 'Seguridad', catTrust: 'Confianza', catPractices: 'Buenas prácticas',
    coverageTrust: 'Edad y registro del dominio, señales de estafa en la dirección, dominios de terceros cargados, formularios de contraseña/pago, datos de tienda (identificación fiscal, contacto y devoluciones) e historial opcional en urlscan.io. Señales con evidencia, sin sello garantizado.',
    urlscanSummary: 'Historial en urlscan.io (opcional)', urlscanLabel: 'Tu clave de API de urlscan.io',
    urlscanHint: 'La clave se usa solo en este análisis, no queda guardada y nada se envía a un escaneo público: solo consultamos el historial del dominio.',
    coverageSecurity: 'HTTPS y certificado SSL, HSTS, CSP, protección contra incorporación, cookies, contenido mixto, archivos sensibles expuestos como .env y .git, reputación del dominio en listas negras públicas y señales de invasión en la página.',
    coverageSeo: 'Título, descripción, enlace canónico, adaptación al celular, vista previa de WhatsApp, robots.txt y sitemap.xml.',
    coveragePractices: 'Tiempo de respuesta, compresión, caché, favicon, codificación y texto alternativo en las imágenes.',
    limitsEyebrow: 'Transparencia', limitsTitle: 'Lo que esta herramienta no hace',
    limit1: 'No es una prueba de invasión (pentest) y no intenta explotar fallas.',
    limit2: 'No garantiza que un sitio esté “100% seguro” — ningún escáner serio promete eso.',
    limit3a: 'Cuando algo no puede confirmarse, el informe dice', limit3b: 'no verificado',
    limit3c: ', en lugar de inventar un resultado.',
    limit4: 'Úsala solo en sitios tuyos o con autorización del dueño.',
    footerA: 'proyecto original de DevFeraBoy',
    footerB: 'Auditoría pasiva de seguridad y SEO. En modo local, los informes quedan en la carpeta relatorios/ del proyecto.',
    docTitle: 'DevGuard Auditoría — seguridad y SEO de tu sitio',
    categories: { security: 'Seguridad', trust: 'Confianza', seo: 'SEO', practices: 'Buenas prácticas' },
    status: { pass: 'Aprobado', warn: 'Atención', fail: 'Problema', unknown: 'No verificado' },
    severity: { critica: 'Crítica', alta: 'Alta', media: 'Media', baixa: 'Baja' },
    severityLabel: 'Gravedad', situation: 'Situación', why: 'Por qué importa', howFix: 'Cómo corregirlo',
    noItems: 'Ningún elemento en esta categoría.',
    counts: (c) => [`${c.fail} problema(s)`, `${c.warn} atención`, `${c.pass} aprobado(s)`, `${c.unknown} no verificado(s)`],
    grade: (s) => s === null ? 'Auditoría no concluyente — el sitio bloqueó la lectura automática.'
      : s >= 90 ? 'Excelente — sitio bien protegido y bien presentado.'
      : s >= 75 ? 'Bien — pocos ajustes para quedar sólido.'
      : s >= 55 ? 'Regular — hay problemas importantes por corregir.'
      : s >= 35 ? 'Débil — corrige primero los puntos críticos.'
      : 'Crítico — el sitio necesita atención urgente.',
    auditOn: 'Auditoría el', serverAnswered: 'el servidor respondió', took: 'tardó',
    savedIn: (f) => `Informe guardado en relatorios/${f}`,
    notSaved: 'Informe no guardado (modo en línea): descarga el .md o el PDF.',
    sameScore: (s) => `Misma nota que la auditoría anterior (${s}/100).`,
    scoreUp: (d, s) => `▲ Subió ${d} punto(s) desde la auditoría anterior (${s}/100).`,
    scoreDown: (d, s) => `▼ Bajó ${d} punto(s) desde la auditoría anterior (${s}/100).`,
    watch: 'Monitorear este sitio semanalmente', watching: 'Monitoreando semanalmente ✓ (clic para parar)',
    reanalyze: 'Reanalizar', remove: 'Quitar', open: 'Abrir', inconclusive: 'no concluyente',
    dueNow: 'Reanálisis vencido — hora de revisar de nuevo',
    nextOn: (d) => `Próximo reanálisis el ${d}`,
    progress: ['Conectando con el sitio…', 'Verificando HTTPS y certificado…', 'Leyendo encabezados de seguridad…',
      'Buscando archivos sensibles expuestos…', 'Analizando SEO y buenas prácticas…', 'Armando tu informe…'],
    errUrl: 'Escribe la dirección del sitio para analizar.',
    errConsent: 'Confirma que el sitio es tuyo o que tienes autorización para auditarlo.',
    errGeneric: 'No fue posible completar la auditoría ahora.',
    copiedPrompt: 'Prompt copiado. Solo pégalo en tu IA de código.',
    copiedMessage: 'Mensaje copiado. Revísalo y envíalo al contacto oficial de la empresa.',
    companySubject: (host) => `Observación sobre el sitio ${host} — puntos de seguridad y SEO`,
    companyBody: (host, score, items) => [
      'Hola, equipo responsable del sitio, ¿cómo están?',
      '',
      `Mi nombre es DevFeraBoy y trabajo creando y corrigiendo sitios. Hice una verificación pública y pasiva del sitio ${host} — solo lectura de la página y de los encabezados, sin intentar acceder a ninguna zona restringida — y encontré algunos puntos que merecen atención${score !== null ? ` (nota general de la auditoría: ${score}/100)` : ''}:`,
      '',
      ...items.map((item) => `- ${item}`),
      '',
      'Esto no significa necesariamente que el sitio haya sido invadido, pero son puntos que pueden afectar la confianza de los visitantes, el posicionamiento en Google y la seguridad de quienes usan el sitio.',
      '',
      'Si les hace sentido, puedo enviar el informe completo sin costo, y también puedo corregir los puntos o recrear el sitio si lo prefieren. Trabajo con páginas profesionales desde R$ 499, con entrega en hasta 7 días después del briefing y el envío completo de los materiales.',
      '',
      'Si este tema no es de su interés, solo ignoren este mensaje — sin ningún problema.',
      '',
      'Atentamente,',
      'DevFeraBoy',
      'devferaboy@proton.me',
      'https://devferaboy.vercel.app',
    ].join('\n'),
    companyBodyClean: (host, score) => [
      'Hola, equipo responsable del sitio, ¿cómo están?',
      '',
      `Mi nombre es DevFeraBoy y trabajo creando y corrigiendo sitios. Hice una verificación pública y pasiva del sitio ${host} y no encontré problemas graves${score !== null ? ` (nota general de la auditoría: ${score}/100)` : ''}. ¡Felicitaciones por el cuidado con el sitio!`,
      '',
      'Si algún día necesitan una página nueva, una reformulación o mantenimiento, quedo a disposición. Trabajo con páginas profesionales desde R$ 499, con entrega en hasta 7 días después del briefing y el envío completo de los materiales.',
      '',
      'Si este tema no es de su interés, solo ignoren este mensaje — sin ningún problema.',
      '',
      'Atentamente,',
      'DevFeraBoy',
      'devferaboy@proton.me',
      'https://devferaboy.vercel.app',
    ].join('\n'),
  },
};

let locale = store.get('devguard-lang') || 'pt';
if (!UI[locale]) locale = 'pt';
let currentResult = null;
let currentFilter = 'all';
let progressTimer = null;
let reportsCache = [];
let watchCache = [];
let localMode = true;

const t = () => UI[locale];
const dateLocale = () => ({ pt: 'pt-BR', en: 'en-US', es: 'es-ES' }[locale]);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function applyLanguage() {
  document.documentElement.lang = dateLocale();
  document.title = t().docTitle;
  document.querySelectorAll('[data-i18n]').forEach((node) => {
    const key = node.dataset.i18n;
    if (t()[key]) node.textContent = t()[key];
  });
  document.querySelectorAll('[data-i18n-tip]').forEach((node) => {
    const key = node.dataset.i18nTip;
    if (t()[key]) node.dataset.tip = t()[key];
  });
  $('#langSelect').value = locale;
  $('#storageNote').textContent = localMode ? t().storageNote : t().storageNoteOnline;
  renderReports();
  renderWatchlist();
  if (currentResult) renderResult(currentResult, null, true);
}

/* Tema */
(function initTheme() {
  const saved = store.get('devguard-theme');
  const prefersLight = window.matchMedia('(prefers-color-scheme: light)').matches;
  document.documentElement.dataset.theme = saved || (prefersLight ? 'light' : 'dark');
  $('#themeToggle').addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    document.documentElement.dataset.theme = next;
    store.set('devguard-theme', next);
  });
})();

// Traduz o resultado atual sem ler o site de novo (o servidor guarda o resultado por 15 min).
async function relocalizeCurrent() {
  if (!currentResult || !currentResult.auditId) return;
  const body = { authorized: true, auditId: currentResult.auditId, locale };
  // Se o resultado já expirou, só refaz a auditoria se o usuário confirmou a autorização na tela.
  if ($('#authorized').checked) body.url = currentResult.inputUrl;
  try {
    const response = await fetch('/api/audit', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    });
    const data = await response.json().catch(() => null);
    if (response.ok && data && data.ok === true) renderResult(data, null, true);
    else if (data && data.error) showError(data.error);
  } catch { /* mantém o resultado atual */ }
}

$('#langSelect').addEventListener('change', async (event) => {
  locale = event.target.value;
  store.set('devguard-lang', locale);
  applyLanguage();
  // Se já há resultado, refaz a auditoria no novo idioma para o relatório,
  // o prompt, o PDF e o .md saírem todos traduzidos.
  if (currentResult && currentResult.locale !== locale) await relocalizeCurrent();
});

function showError(message) {
  const box = $('#formError');
  box.textContent = message;
  box.hidden = !message;
}

function startProgress() {
  const steps = t().progress;
  let index = 0;
  $('#progress').hidden = false;
  $('#progressText').textContent = steps[0];
  $('#progressFill').style.width = '12%';
  progressTimer = setInterval(() => {
    index = Math.min(index + 1, steps.length - 1);
    $('#progressText').textContent = steps[index];
    $('#progressFill').style.width = `${12 + index * 16}%`;
  }, 1400);
}

function stopProgress() {
  clearInterval(progressTimer);
  $('#progressFill').style.width = '100%';
  setTimeout(() => { $('#progress').hidden = true; }, 350);
}

/* Relatórios e monitoramento salvos na pasta relatorios/ do projeto */
async function loadServerData() {
  try {
    const [reportsRes, watchRes] = await Promise.all([
      fetch('/api/reports'), fetch('/api/reports?watch=1'),
    ]);
    if (reportsRes.status === 403) { localMode = false; }
    const reportsData = await reportsRes.json().catch(() => null);
    const watchData = await watchRes.json().catch(() => null);
    if (reportsData && reportsData.ok) reportsCache = reportsData.reports;
    if (watchData && watchData.ok) watchCache = watchData.watchlist;
  } catch {
    localMode = false;
  }
  $('#storageNote').textContent = localMode ? t().storageNote : t().storageNoteOnline;
  renderReports();
  renderWatchlist();
}

function hostOf(url) {
  try { return new URL(url).hostname; } catch { return url; }
}

function renderReports() {
  const wrap = $('#historyWrap');
  const list = $('#historyList');
  list.replaceChildren();
  wrap.hidden = !localMode || reportsCache.length === 0;
  for (const item of reportsCache.slice(0, 8)) {
    const li = el('li');
    const left = el('div');
    left.append(el('span', 'host', item.host));
    left.append(el('span', 'when', new Date(item.checkedAt).toLocaleString(dateLocale())));
    const right = el('div');
    right.append(el('span', 'score', item.score === null ? `${t().inconclusive} ` : `${item.score}/100 `));
    const open = el('button', 'row-btn', t().open);
    open.dataset.tip = t().tipOpen;
    open.type = 'button';
    open.addEventListener('click', async () => {
      const res = await fetch(`/api/reports?id=${encodeURIComponent(item.id)}`);
      const data = await res.json().catch(() => null);
      if (data && data.ok) {
        $('#urlInput').value = data.report.inputUrl;
        renderResult(data.report, null);
      }
    });
    const again = el('button', 'row-btn', t().reanalyze);
    again.dataset.tip = t().tipReanalyze;
    again.type = 'button';
    again.addEventListener('click', () => fillForReanalyze(item.url));
    const remove = el('button', 'row-btn danger', t().remove);
    remove.dataset.tip = t().tipRemove;
    remove.type = 'button';
    remove.addEventListener('click', async () => {
      await fetch(`/api/reports?id=${encodeURIComponent(item.id)}`, { method: 'DELETE' });
      reportsCache = reportsCache.filter((entry) => entry.id !== item.id);
      renderReports();
    });
    right.append(open, document.createTextNode(' '), again, document.createTextNode(' '), remove);
    li.append(left, right);
    list.append(li);
  }
}

function fillForReanalyze(url) {
  $('#urlInput').value = url;
  $('#authorized').checked = false;
  $('#urlInput').scrollIntoView({ behavior: motion(), block: 'center' });
  $('#authorized').focus();
}

async function saveWatchlist(list) {
  watchCache = list.slice(0, 12);
  renderWatchlist();
  if (localMode) {
    try {
      await fetch('/api/reports?watch=1', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ watchlist: watchCache }),
      });
    } catch { /* lista continua visível nesta sessão */ }
  }
}

function renderWatchlist() {
  const wrap = $('#watchWrap');
  const ul = $('#watchList');
  ul.replaceChildren();
  wrap.hidden = watchCache.length === 0;
  for (const item of watchCache) {
    const li = el('li');
    const left = el('div');
    left.append(el('span', 'host', item.host));
    const due = new Date(item.nextAt) <= new Date();
    const when = el('span', 'when', due
      ? t().dueNow
      : t().nextOn(new Date(item.nextAt).toLocaleDateString(dateLocale())));
    if (due) when.classList.add('due');
    left.append(when);
    const right = el('div');
    right.append(el('span', 'score', item.score === null ? `${t().inconclusive} ` : `${item.score}/100 `));
    const again = el('button', 'row-btn', t().reanalyze);
    again.dataset.tip = t().tipReanalyze;
    again.type = 'button';
    again.addEventListener('click', () => fillForReanalyze(item.url));
    const remove = el('button', 'row-btn danger', t().remove);
    remove.dataset.tip = t().tipRemove;
    remove.type = 'button';
    remove.addEventListener('click', () => {
      saveWatchlist(watchCache.filter((entry) => entry.host !== item.host));
      updateWatchButton();
    });
    right.append(again, document.createTextNode(' '), remove);
    li.append(left, right);
    ul.append(li);
  }
}

function updateWatchButton() {
  const button = $('#watchButton');
  if (!currentResult) return;
  const host = hostOf(currentResult.finalUrl);
  const watching = watchCache.some((item) => item.host === host);
  button.textContent = watching ? t().watching : t().watch;
}

$('#watchButton').addEventListener('click', () => {
  if (!currentResult) return;
  const host = hostOf(currentResult.finalUrl);
  if (watchCache.some((item) => item.host === host)) {
    saveWatchlist(watchCache.filter((item) => item.host !== host));
  } else {
    saveWatchlist([{
      host,
      url: currentResult.inputUrl,
      score: currentResult.scores.overall,
      lastAt: currentResult.checkedAt,
      nextAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString(),
    }, ...watchCache]);
  }
  updateWatchButton();
});

/* Resultado */
function renderResult(result, previous, keepScroll = false) {
  currentResult = result;
  const section = $('#results');
  section.hidden = false;
  const host = hostOf(result.finalUrl);
  $('#resultTitle').textContent = host;
  const when = new Date(result.checkedAt).toLocaleString(dateLocale());
  $('#resultMeta').textContent =
    `${t().grade(result.scores.overall)} ${t().auditOn} ${when}` +
    (result.statusCode ? ` · ${t().serverAnswered} ${result.statusCode}` : '') +
    ` · ${t().took} ${(result.durationMs / 1000).toFixed(1).replace('.', locale === 'en' ? '.' : ',')}s.`;

  const delta = $('#resultDelta');
  const previousScore = previous
    ? (typeof previous.score === 'number' ? previous.score
      : previous.scores && typeof previous.scores.overall === 'number' ? previous.scores.overall : null)
    : null;
  if (previousScore !== null && typeof result.scores.overall === 'number') {
    const diff = result.scores.overall - previousScore;
    delta.hidden = false;
    delta.className = `delta ${diff > 0 ? 'up' : diff < 0 ? 'down' : ''}`;
    delta.textContent = diff === 0 ? t().sameScore(previousScore)
      : diff > 0 ? t().scoreUp(diff, previousScore) : t().scoreDown(Math.abs(diff), previousScore);
  } else {
    delta.hidden = true;
  }

  const saved = $('#savedNote');
  saved.hidden = false;
  saved.textContent = result.savedReport
    ? t().savedIn(result.savedReport.mdFile)
    : t().notSaved;

  const capNote = $('#scoreNote');
  const capped = result.scores && result.scores.capped;
  capNote.hidden = !capped;
  capNote.textContent = capped ? t().scoreCapped(capped.limit) : '';

  $('#scoreOverall').textContent = result.scores.overall === null ? '—' : result.scores.overall;
  const ring = $('#ringFill');
  ring.style.strokeDashoffset = String(326.7 * (1 - (result.scores.overall || 0) / 100));
  ring.style.stroke = result.scores.overall === null ? 'var(--gray)'
    : result.scores.overall >= 75 ? 'var(--green)'
    : result.scores.overall >= 55 ? 'var(--amber)' : 'var(--red)';

  const counts = $('#resultCounts');
  counts.replaceChildren();
  const labels = t().counts(result.counts);
  ['fail', 'warn', 'pass', 'unknown'].forEach((kind, index) => {
    counts.append(el('span', `count-chip ${kind}`, labels[index]));
  });

  const grid = $('#categoryGrid');
  grid.replaceChildren();
  for (const key of ['security', 'trust', 'seo', 'practices']) {
    const score = result.scores[key];
    const card = el('article', 'category-card tilt');
    card.append(el('h3', '', t().categories[key]));
    card.append(el('div', 'cat-score', score === null || score === undefined ? '—' : `${score}/100`));
    const bar = el('div', 'category-bar');
    const fill = el('span');
    fill.style.width = `${score || 0}%`;
    fill.style.background = score === null ? 'var(--gray)'
      : score >= 75 ? 'var(--green)' : score >= 55 ? 'var(--amber)' : 'var(--red)';
    bar.append(fill);
    card.append(bar);
    grid.append(card);
  }

  renderComparison(result, previous);
  renderFindings();
  updateWatchButton();
  $('#promptText').textContent = result.promptMarkdown;
  $('#copyFeedback').textContent = '';
  $('#companyPanel').hidden = true;
  bindTilt(section);
  if (!keepScroll) {
    section.scrollIntoView({ behavior: motion(), block: 'start' });
    // Leitores de tela passam a ler o resultado; o foco vai para o título.
    const title = $('#resultTitle');
    title.tabIndex = -1;
    title.focus({ preventScroll: true });
  }
}

/* Botões que aparecem ao passar o mouse em cada item */
function toast(message) {
  let box = $('#toast');
  if (!box) {
    box = el('div', 'toast');
    box.id = 'toast';
    box.setAttribute('role', 'status');
    box.setAttribute('aria-live', 'polite');
    document.body.append(box);
  }
  box.textContent = message;
  box.classList.add('show');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => box.classList.remove('show'), 2200);
}

async function writeClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const area = document.createElement('textarea');
      area.value = text;
      area.setAttribute('readonly', '');
      area.className = 'sr-only';
      document.body.append(area);
      area.select();
      const ok = document.execCommand('copy');
      area.remove();
      return ok;
    } catch { return false; }
  }
}

function copyIcon() {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  for (const [name, value] of Object.entries({
    viewBox: '0 0 24 24', 'aria-hidden': 'true', fill: 'none', stroke: 'currentColor',
    'stroke-width': '2', 'stroke-linecap': 'round', 'stroke-linejoin': 'round',
  })) svg.setAttribute(name, value);
  const rect = document.createElementNS(ns, 'rect');
  for (const [name, value] of Object.entries({ x: '9', y: '9', width: '11', height: '11', rx: '2' })) rect.setAttribute(name, value);
  const path = document.createElementNS(ns, 'path');
  path.setAttribute('d', 'M5 15V6a2 2 0 0 1 2-2h9');
  svg.append(rect, path);
  return svg;
}

function itemText(item) {
  const lines = [`${item.title} — ${t().status[item.status] || item.status}`, `${t().situation}: ${item.detail}`];
  if (item.status !== 'pass') lines.push(`${t().why}: ${item.impact}`, `${t().howFix}: ${item.fix}`);
  return lines.join('\n');
}

function actionButton(labelKey, tipKey, getText) {
  const button = el('button', 'mini-btn');
  button.type = 'button';
  button.dataset.tip = t()[tipKey];
  const label = el('span', '', t()[labelKey]);
  button.append(copyIcon(), label);
  button.addEventListener('click', async () => {
    const ok = await writeClipboard(getText());
    toast(ok ? t().toastCopied : t().toastCopyFail);
    if (!ok) return;
    button.classList.add('done');
    label.textContent = t().copied;
    setTimeout(() => { button.classList.remove('done'); label.textContent = t()[labelKey]; }, 1600);
  });
  return button;
}

function renderComparison(result, previous) {
  const box = $('#compareBox');
  const prev = previous && previous.findings ? previous : null;
  if (!prev || !result.scores || !prev.scores) { box.hidden = true; return; }
  box.hidden = false;
  $('#compareSub').textContent = t().compareSub(
    new Date(prev.checkedAt).toLocaleString(dateLocale()));
  const scores = $('#compareScores');
  scores.replaceChildren();
  const rows = [['overall', t().overall],
    ['security', t().categories.security], ['trust', t().categories.trust],
    ['seo', t().categories.seo], ['practices', t().categories.practices]];
  for (const [key, label] of rows) {
    const before = prev.scores[key];
    const now = result.scores[key];
    const card = el('div', 'compare-score');
    card.append(el('span', 'compare-label', label));
    const value = el('strong', '',
      `${before === null || before === undefined ? '—' : before} → ${now === null || now === undefined ? '—' : now}`);
    if (typeof before === 'number' && typeof now === 'number') {
      value.className = now > before ? 'up' : now < before ? 'down' : '';
    }
    card.append(value);
    scores.append(card);
  }
  const prevById = new Map(prev.findings.map((item) => [item.id, item]));
  const fixed = [];
  const fresh = [];
  const still = [];
  for (const item of result.findings) {
    const before = prevById.get(item.id);
    if (!before) continue;
    const wasBad = before.status === 'fail' || before.status === 'warn';
    const isBad = item.status === 'fail' || item.status === 'warn';
    if (wasBad && item.status === 'pass') fixed.push(item.title);
    else if (!wasBad && isBad) fresh.push(item.title);
    else if (wasBad && isBad) still.push(item.title);
  }
  const lists = $('#compareLists');
  lists.replaceChildren();
  for (const [label, items, kind] of [
    [t().compareFixed, fixed, 'fixed'],
    [t().compareNew, fresh, 'new'],
    [t().compareStill, still, 'still'],
  ]) {
    const col = el('div', `compare-list ${kind}`);
    col.append(el('h3', '', `${label} (${items.length})`));
    const ul = el('ul');
    if (!items.length) ul.append(el('li', 'muted', t().compareNone));
    for (const title of items) ul.append(el('li', '', title));
    col.append(ul);
    lists.append(col);
  }
}

function renderFindings() {
  const wrap = $('#findings');
  wrap.replaceChildren();
  if (!currentResult) return;
  const order = { fail: 0, warn: 1, unknown: 2, pass: 3 };
  const items = currentResult.findings
    .filter((item) => currentFilter === 'all' || item.status === currentFilter)
    .slice()
    .sort((a, b) => order[a.status] - order[b.status]);
  if (!items.length) {
    wrap.append(el('p', 'muted', t().noItems));
    return;
  }
  for (const item of items) {
    const card = el('article', `finding ${item.status}`);
    const head = el('div', 'finding-head');
    head.append(el('h3', '', item.title));
    const badges = el('div', 'badges');
    badges.append(el('span', 'badge', t().categories[item.category] || item.category));
    if (item.status === 'fail' || item.status === 'warn') {
      badges.append(el('span', `badge sev-${item.severity}`,
        `${t().severityLabel} ${t().severity[item.severity] || item.severity}`));
    }
    badges.append(el('span', `badge ${item.status}`, t().status[item.status] || item.status));
    head.append(badges);
    card.append(head);
    const detail = el('p');
    detail.append(el('strong', '', `${t().situation}: `), document.createTextNode(item.detail));
    card.append(detail);
    if (item.status !== 'pass') {
      const impact = el('p');
      impact.append(el('strong', '', `${t().why}: `), document.createTextNode(item.impact));
      const fix = el('p');
      fix.append(el('strong', '', `${t().howFix}: `), document.createTextNode(item.fix));
      card.append(impact, fix);
    }
    const actions = el('div', 'finding-actions');
    if (item.status !== 'pass' && item.fix) actions.append(actionButton('copyFix', 'tipCopyFix', () => item.fix));
    actions.append(actionButton('copyItem', 'tipCopyItem', () => itemText(item)));
    card.append(actions);
    wrap.append(card);
  }
}

document.querySelectorAll('.filter').forEach((button) => {
  button.addEventListener('click', () => {
    document.querySelectorAll('.filter').forEach((b) => b.classList.remove('active'));
    button.classList.add('active');
    currentFilter = button.dataset.filter;
    renderFindings();
  });
});

/* Auditoria */
async function runAudit(url) {
  showError('');
  const button = $('#auditButton');
  button.disabled = true;
  button.textContent = t().analyzing;
  startProgress();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 90000);
  try {
    const response = await fetch('/api/audit', {
      signal: controller.signal,
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, authorized: true, locale, urlscanApiKey: ($('#urlscanKey') || {}).value || '' }),
    });
    const data = await response.json().catch(() => null);
    if (!response.ok || !data || data.ok !== true) {
      throw new Error((data && data.error) || t().errGeneric);
    }
    const host = hostOf(data.finalUrl);
    let previous = reportsCache.find((item) => item.host === host) || null;
    if (previous && previous.id) {
      try {
        const prevRes = await fetch(`/api/reports?id=${encodeURIComponent(previous.id)}`);
        const prevData = await prevRes.json().catch(() => null);
        if (prevData && prevData.ok) previous = prevData.report;
      } catch { /* comparacao fica so com a nota */ }
    }
    const watched = watchCache.find((item) => item.host === host);
    if (watched) {
      watched.score = data.scores.overall;
      watched.lastAt = data.checkedAt;
      watched.nextAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
      saveWatchlist(watchCache);
    }
    renderResult(data, previous);
    loadServerData();
  } catch (error) {
    showError(error && error.name === 'AbortError' ? t().errTimeout : (error.message || t().errGeneric));
  } finally {
    clearTimeout(timer);
    stopProgress();
    button.disabled = false;
    button.textContent = t().analyze;
  }
}


$('#auditForm').addEventListener('submit', async (event) => {
  event.preventDefault();
  const url = $('#urlInput').value.trim();
  if (!url) return showError(t().errUrl);
  if (!$('#authorized').checked) return showError(t().errConsent);
  await runAudit(url);
});

/* Prompt: copiar, baixar, imprimir */
async function copyText(text, feedbackSelector, message) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const area = document.createElement('textarea');
    area.value = text;
    document.body.append(area);
    area.select();
    document.execCommand('copy');
    area.remove();
  }
  $(feedbackSelector).textContent = message;
}

$('#copyPrompt').addEventListener('click', () =>
  copyText($('#promptText').textContent, '#copyFeedback', t().copiedPrompt));

$('#downloadPrompt').addEventListener('click', () => {
  const blob = new Blob([$('#promptText').textContent], { type: 'text/markdown;charset=utf-8' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = `devguard-prompt-${locale}.md`;
  link.click();
  URL.revokeObjectURL(link.href);
});

$('#printReport').addEventListener('click', () => window.print());

/* Mensagem para a empresa do site auditado */
function buildCompanyMessage() {
  if (!currentResult) return;
  const host = hostOf(currentResult.finalUrl);
  const problems = currentResult.findings
    .filter((item) => item.status === 'fail' || item.status === 'warn')
    .slice(0, 5)
    .map((item) => `${item.title} — ${item.detail}`);
  $('#companySubject').value = t().companySubject(host);
  $('#companyBody').value = problems.length
    ? t().companyBody(host, currentResult.scores.overall, problems)
    : t().companyBodyClean(host, currentResult.scores.overall);
  updateMailLink();
}

function updateMailLink() {
  const to = $('#companyEmailInput').value.trim();
  const subject = encodeURIComponent($('#companySubject').value);
  const body = encodeURIComponent($('#companyBody').value);
  $('#openCompanyMail').href = `mailto:${to}?subject=${subject}&body=${body}`;
}

$('#companyEmailButton').addEventListener('click', () => {
  const panel = $('#companyPanel');
  panel.hidden = !panel.hidden;
  if (!panel.hidden) {
    buildCompanyMessage();
    panel.scrollIntoView({ behavior: motion(), block: 'nearest' });
  }
});
['companyEmailInput', 'companySubject', 'companyBody'].forEach((id) => {
  document.getElementById(id).addEventListener('input', updateMailLink);
});
$('#copyCompany').addEventListener('click', () =>
  copyText(`${$('#companySubject').value}\n\n${$('#companyBody').value}`,
    '#companyFeedback', t().copiedMessage));

/* Movimento: revelação no scroll e inclinação 3D sutil */
function bindTilt(root = document) {
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  root.querySelectorAll('.tilt').forEach((card) => {
    if (card.dataset.tiltBound) return;
    card.dataset.tiltBound = '1';
    card.addEventListener('pointermove', (event) => {
      const rect = card.getBoundingClientRect();
      const x = (event.clientX - rect.left) / rect.width - 0.5;
      const y = (event.clientY - rect.top) / rect.height - 0.5;
      card.style.transform = `perspective(900px) rotateX(${(-y * 5).toFixed(2)}deg) rotateY(${(x * 5).toFixed(2)}deg) translateY(-2px)`;
    });
    card.addEventListener('pointerleave', () => { card.style.transform = ''; });
  });
}

(function initReveal() {
  const items = document.querySelectorAll('.reveal');
  if (!('IntersectionObserver' in window) ||
      window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    items.forEach((item) => item.classList.add('visible'));
    return;
  }
  const observer = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      if (entry.isIntersecting) {
        entry.target.classList.add('visible');
        observer.unobserve(entry.target);
      }
    }
  }, { threshold: 0.12 });
  items.forEach((item) => observer.observe(item));
})();

applyLanguage();
bindTilt();
loadServerData();
