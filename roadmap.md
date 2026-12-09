# Sentinela v2
- [x] Modular HTTP transport, scope, budgets, cookies and optional browser interface
- [x] Deep bounded HTML/JS/API discovery and WordPress inventory
- [x] Evidence validation, safe tests and minimal masked data
- [x] Module controls, honest coverage and TXT report
- [x] Safety, fixture and end-to-end verification

Scope limits: browser/test accounts remain disabled by design; authenticated tests, controlled SSRF callback, active upload/XXE and live advisory feeds are not part of this phase.

## Provas sem dados privados
- [x] Omitir integralmente valores sensíveis e proteger identificadores de evidência
- [x] Ampliar classificação contextual e provas de exposição sem nova coleta
- [x] Validar relatório na tela e TXT, regressões e fluxo de scan
- [x] Manter análise atual sem conectar outro serviço de IA, conforme escolha do usuário

## Painel para o responsável pelo site
- [x] Agrupar evidências existentes de usuários, credenciais, banco e integrações sem valores privados
- [x] Mostrar localização, confiança e limites; referências não significam acesso comprovado
- [x] Verificar categorias, detalhes e apresentação em computador e celular

Verificação: 12 testes aprovados; categorias e detalhes validados com respostas fictícias na tela, sem overflow. Scan real em example.com retornou erro de transporte "fetch failed", sem erro de página; não foi possível validar resultado real nesta execução.

## Evidências acionáveis sem exposição
- [x] Identificar nomes de campos e localização para correção, sem prefixos, sufixos ou valores reais
- [x] Validar projeção na tela e no TXT com testes de privacidade

Verificação: 43 testes aprovados; campos fictícios `email` e `access_token` exibidos na tela sem valores reais. O scan real de example.com continua indisponível neste ambiente por "fetch failed"; a apresentação foi validada com resposta controlada.
