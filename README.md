# MEC SS — Assignment #2: Secure Coding and Vulnerability Detection

**Unidade Curricular:** Software Seguro (MEC / DEI / FCTUC)  
**Docente:** Prof. José D’Abruzzo Pereira  
**Ano Letivo:** 2026/2027  

## Identificação do Estudante (Trabalho Individual)

- **Nome:** José Augusto Oliveira Azevedo (`uc2026146751`)
- **Email:** uc2026146751@student.uc.pt
- **Repositório:** https://github.com/joseaaz/mec-ss-2026-a2

---

## Descrição da Solução

Aplicação web desenvolvida em **Python (Flask)** com base de dados **PostgreSQL**, totalmente contentorizada com **Docker** e **Docker Compose**.

### Exercício 1 — Codificação Segura

Para cada funcionalidade foram implementadas duas versões lado a lado — uma **vulnerável** (para demonstração e testes) e outra **segura** (aplicando boas práticas de codificação segura):

1. **Parte 1.1 — Autenticação (`/part1.html`)**
   - **Vulnerável (`/part1_vulnerable`):** SQL Injection em `v_username` e `v_password`, credenciais enviadas por `GET` (CWE-598) e enumeração de utilizadores (mensagens distintas).
   - **Segura (`/part1_correct`):** Queries parametrizadas (`%s`), *hashing* com `PBKDF2-HMAC-SHA256` (600 000 iterações e *salt* aleatório de 16 bytes), comparação em tempo constante (`hmac.compare_digest`), mensagem de erro genérica, cookies `HttpOnly`/`SameSite=Lax`, e rotas de registo (`/register`) e *logout* (`/logout`).
   - **Challenge — Autenticação de Dois Fatores (2FA via TOTP, RFC 6238):** Implementada na versão segura com `pyotp` e `qrcode[pil]` (com migração idempotente `ensure_totp_schema` no arranque para as colunas `totp_secret` e `totp_enabled`). No registo (`/register` → `register_2fa.html`) é apresentado o QR code e o segredo Base32 para apps autenticadoras (Google Authenticator, Authy, FreeOTP). No login (`/part1_correct` → `/verify_2fa`), após validar a password, é criada uma sessão intermédia (`pending_2fa_user_id`), exigindo o código de 6 dígitos com proteção Anti-CSRF (`hmac.compare_digest`) e limite de tentativas falhadas na sessão.

2. **Parte 1.2 — Mensagens (`/part2.html`)** — protegida por `@login_required`
   - **Vulnerável (`/part2_vulnerable`):** SQL Injection via delimitador *dollar-quoted* (`$$`), ausência de proteção CSRF (aceita `GET`/`POST`) e Stored XSS (`{{ msg | safe }}`).
   - **Segura (`/part2_correct`):** Apenas `POST`, validação de token Anti-CSRF por sessão (`hmac.compare_digest`), validação de tamanho no servidor (máx. 256 caracteres), query parametrizada e *auto-escaping* nativo do Jinja2.

3. **Parte 1.3 — Pesquisa Avançada de Livros (`/part3.html`)** — protegida por `@login_required`
   - **Vulnerável (`/part3_vulnerable`):** SQL Injection nos filtros de texto, preços, datas, ordenação e limite.
   - **Segura (`/part3_correct`):** Queries parametrizadas (`%s`), validação de tipos/intervalos (preços e datas com `datetime.date`) e *allowlists* estritas para categorias, colunas de pesquisa, limite de resultados e ordenação.

### Exercício 2 — Deteção de Vulnerabilidades

- **SAST + CI/CD (GitHub Actions):** **Bandit** e **Semgrep OSS** integrados em `.github/workflows/static-analysis.yml`, gerando artefactos `bandit-results.json` e `semgrep-results.sarif` em cada *push*.
- **DAST:** **OWASP ZAP 2.17.1** executado sobre sessão autenticada com valores de domínio válidos.
- **Revisão semântica assistida por LLM (opcional):** **GitHub Copilot Chat**.
- **Provas de Conceito (PoCs) em `poc/`:**
  - `poc/exploit_poc_part1.py` — *Blind SQL Injection* (Boolean-based) em `/part1_vulnerable` (enumera as tabelas do schema `public`).
  - `poc/exploit_poc_part2.py` — *SQL Injection* via *dollar-quoting* (`$$`) em `/part2_vulnerable` (*stacked query* com extração para o histórico de mensagens).

---

## Como Executar a Aplicação

### Requisitos
- Docker e Docker Compose

### Iniciar os contentores
Na raiz do repositório:

```bash
docker compose -f docker-compose-python-psql.yml up -d
```

### Aceder à aplicação
- **Aplicação:** http://localhost:8080/
- **Autenticação (1.1):** http://localhost:8080/part1.html
- **Mensagens (1.2):** http://localhost:8080/part2.html
- **Pesquisa de Livros (1.3):** http://localhost:8080/part3.html

Primeiro acesso (2FA): criar uma conta em /register, adicionar o QR code (ou o segredo Base32) a uma app autenticadora (Google Authenticator, Authy, FreeOTP) e iniciar sessão em /part1_correct.


### Parar os contentores

```bash
docker compose -f docker-compose-python-psql.yml down
```

---

## Executar as Provas de Conceito (PoC)

Com a aplicação a correr localmente:

```bash
python poc/exploit_poc_part1.py
python poc/exploit_poc_part2.py
```

---

## Entregáveis e Estrutura Relevante

- `reports/2026-2027_SS_Assignment2_uc2026146751.pdf` — Relatório final (inclui justificação das ferramentas, análise TP/FP/FN segundo Antunes & Vieira 2015, secção 2.4 de 2FA TOTP e Apêndice A com todos os alertas).
- `reports/Analise_SAST_DAST_Exercicio2-v4.xlsx` — Folha de cálculo final com as tabelas detalhadas de classificação e métricas (pós-2FA).
- `reports/copilot-review-after-2fa.md` — Registo da revisão semântica assistida por LLM (GitHub Copilot Chat).
- `reports/SAST_results/` — Artefactos JSON/SARIF e respetivos arquivos (incluindo execuções `before_2fa` e `after_2fa`).
- `poc/` — Scripts Python e evidências dos PoCs.
- `.github/workflows/static-analysis.yml` — Pipeline de análise estática em GitHub Actions.