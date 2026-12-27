# MEC SS - Assignment 2: Secure Coding and Vulnerability Detection

**Unidade Curricular:** Software Seguro (MEC / DEI / FCTUC)  
**Ano Letivo:** 2026/2027  

## Identificação do Estudante (Trabalho Individual)

- **Nome:** José Augusto Azevedo
- **Email:** uc2026146751@student.uc.pt
- **Repositório:** https://github.com/joseaaz/mec-ss-2026-a2

---

## Descrição da Solução

Foi desenvolvida uma aplicação web em **Python (Flask)** com base de dados **PostgreSQL**, totalmente contentorizada através de **Docker** e **Docker Compose**.

Para cada funcionalidade do Exercício 1 foram implementadas duas versões lado a lado — uma **vulnerável** (para demonstração e testes) e outra **segura** (aplicando boas práticas de codificação segura):

1. **Parte 1.1 — Autenticação (`/part1.html`)**
   - **Vulnerável (`/part1_vulnerable`):** SQL Injection em `v_username` e `v_password` e enumeração de utilizadores (mensagens distintas).
   - **Segura (`/part1_correct`):** Queries parametrizadas (`%s`), hashing de passwords com PBKDF2-HMAC-SHA256 (600 000 iterações e *salt* aleatório), comparação em tempo constante (`hmac.compare_digest`), mensagem de erro genérica e rotas de registo (`/register`) e logout (`/logout`).

2. **Parte 1.2 — Mensagens (`/part2.html`)**
   - Acesso protegido por `@login_required`.
   - **Vulnerável (`/part2_vulnerable`):** SQL Injection via delimitador *dollar-quoted* (`$$`), ausência de proteção CSRF e Stored XSS (`{{ msg | safe }}`).
   - **Segura (`/part2_correct`):** Validação de token Anti-CSRF por sessão (`hmac.compare_digest`), validação de tamanho no servidor (máx. 256 caracteres), query parametrizada e auto-escaping do Jinja2.

3. **Parte 1.3 — Pesquisa Avançada de Livros (`/part3.html`)**
   - Acesso protegido por `@login_required`.
   - **Vulnerável (`/part3_vulnerable`):** SQL Injection nos filtros de texto, preços, datas, ordenação e limite.
   - **Segura (`/part3_correct`):** Queries parametrizadas, validação de tipos/intervalos (preços e datas com `datetime.date`) e *allowlists* para categorias, colunas de pesquisa, limite de resultados e ordenação.

---

## Como Executar a Aplicação

### Requisitos
- Docker e Docker Compose

### Passos
1. Na raiz do repositório, iniciar os contentores Python e PostgreSQL: 
   docker compose -f docker-compose-python-psql.yml up -d

### Aceder à aplicação

. Aplicação: http://localhost:8080/
. Autenticação (1.1): http://localhost:8080/part1.html
. Mensagens (1.2): http://localhost:8080/part2.html
. Pesquisa de Livros (1.3): http://localhost:8080/part3.html


Para parar os contentores:
    docker compose -f docker-compose-python-psql.yml down


---

