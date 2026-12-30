#!/usr/bin/env python
# -*- coding: utf-8 -*-

# [Enunciado 1.1, pontos 1-3] Importar as ferramentas de hash, comparação e sessão usadas na autenticação.
import base64
import hashlib
import hmac
import logging
import math
import os
import re
import secrets
from datetime import date, timedelta
from functools import wraps
import io

from flask import Flask, render_template, render_template_string, request, redirect, session
import psycopg2
import pyotp
import qrcode


# [Enunciado 1.1, ponto 1] Criar a aplicação antes de configurar chave e opções de sessão.
app = Flask(__name__)
# [Enunciado 1.1, ponto 1] Usar SECRET_KEY configurável e fallback aleatório para assinar a sessão Flask.
app.secret_key = os.environ.get("SECRET_KEY", os.urandom(32))
# [Enunciado 1.1, ponto 1] Restringir acesso JavaScript ao cookie e reduzir envios cross-site.
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# [Enunciado 1.1, ponto 6; infraestrutura das Partes 1.2 e 1.3] Registar eventos técnicos sem credenciais.
logger = logging.getLogger("logger")
# [Enunciado 1.1, ponto 2] Aumentar o custo de testar passwords roubadas através de PBKDF2.
PBKDF2_ITERATIONS = 600_000

# [Enunciado 1.3, ponto 1.c] Mapear os IDs HTML para os nomes existentes na coluna category.
CATEGORY_MAP = {
    "1": "Programming",
    "2": "Databases",
    "3": "HTML & Web design",
}
# [Enunciado 1.3, ponto 1.d] Limitar campos pesquisáveis; identificadores SQL não aceitam parâmetros %s.
SEARCH_COLUMNS = ("title", "authors", "description", "keywords", "notes")
# [Enunciado 1.3, ponto 1.c] Aceitar apenas os limites de resultados definidos pelo formulário.
RESULT_LIMITS = frozenset({"5", "10", "25", "50", "100"})
# [Enunciado 1.3, ponto 1.d] Converter ordenação em fragmentos SQL fixos, nunca em texto do pedido.
SORT_OPTIONS = {
    "0": "recomendation DESC",
    "1": "book_date DESC",
}


def _optional_price(form, field_name):
    # [Enunciado 1.3, ponto 1.c] Converter preços preenchidos e rejeitar valores não finitos.
    raw_value = form.get(field_name, "").strip()
    if not raw_value:
        return None
    value = float(raw_value)
    if not math.isfinite(value):
        raise ValueError("invalid price")
    return value


def hash_password(password, salt=None):
    """[Enunciado 1.1, ponto 2] Gerar hash PBKDF2-SHA256 e salt hexadecimal para users."""
    # [Enunciado 1.1, ponto 2] Usar salt aleatório por password impede hashes iguais para passwords iguais.
    salt_hex = salt if salt is not None else secrets.token_bytes(16).hex()
    # [Enunciado 1.1, ponto 2] Converter o salt para bytes e derivar o hash persistido na tabela users.
    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        PBKDF2_ITERATIONS,
    ).hex()
    return password_hash, salt_hex


def login_required(view):
    # [Enunciado 1.1, ponto 3] Preservar os metadados da rota protegida ao aplicar o decorador.
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        # [Enunciado 1.1, ponto 3] Sem utilizador na sessão, redirecionar ao login e bloquear a rota.
        if "user" not in session:
            return redirect("/part1.html")
        return view(*args, **kwargs)
    return wrapped_view




@app.route("/")
def home():
    return render_template("index.html");



@app.route("/part1.html", methods=['GET'])
def login():
    # [Mensagem pós-login] Ler a mensagem guardada na sessão e removê-la para não repetir ao atualizar.
    message = session.pop("login_message", None)
    return render_template("part1.html", message=message);


@app.route("/register", methods=["GET", "POST"])
def register():
    # [Registo] No pedido GET, apresentar o formulário básico sem alterar a base de dados.
    if request.method == "GET":
        return render_template_string("""
            <!doctype html>
            <html lang="pt">
              <head><meta charset="utf-8"><title>Registo</title></head>
              <body>
                <h1>Registar utilizador</h1>
                {% if message %}<p role="status">{{ message }}</p>{% endif %}
                <form method="POST">
                  <label>Username <input name="username" maxlength="32" required></label>
                  <label>Password <input type="password" name="password" required></label>
                  <button type="submit">Registar</button>
                </form>
                <a href="/part1.html">Voltar ao login</a>
              </body>
            </html>
        """, message=None)

    # [Registo] Validar ambos os campos e respeitar o limite real da coluna username.
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    if not username or len(username) > 32 or not password:
        return render_template_string("""
            <!doctype html><html lang="pt"><meta charset="utf-8">
            <title>Registo</title><p role="alert">Username ou password inválidos.</p>
            <a href="/register">Tentar novamente</a>
        """), 400

    # [Segurança] Derivar uma password forte com salt aleatório antes de guardar na BD.
    password_hash, salt = hash_password(password)

    # [TOTP] Gerar um segredo Base32 exclusivo para esta nova conta.
    totp_secret = pyotp.random_base32()
    totp = pyotp.TOTP(totp_secret)
    totp_uri = totp.provisioning_uri(name=username, issuer_name="DDSS Assignment 2")

    # [TOTP] Renderizar o QR diretamente como uma data URI PNG.
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M)
    qr.add_data(totp_uri)
    qr.make(fit=True)
    qr_image = qr.make_image(fill_color="black", back_color="white")
    qr_buffer = io.BytesIO()
    qr_image.save(qr_buffer, format="PNG")
    totp_qr = "data:image/png;base64," + base64.b64encode(qr_buffer.getvalue()).decode("ascii")

    conn = get_db()
    try:
        with conn.cursor() as cur:
            # [TOTP] Guardar segredo e ativar a autenticação de dois fatores na criação da conta.
            cur.execute(
                "INSERT INTO users (username, password, salt, totp_secret, totp_enabled) "
                "VALUES (%s, %s, %s, %s, TRUE)",
                (username, password_hash, salt, totp_secret),
            )
        conn.commit()
    except psycopg2.IntegrityError:
        # [Segurança] Evitar exceções internas e informar duplicação da chave primária.
        conn.rollback()
        return render_template_string("""
            <!doctype html><html lang="pt"><meta charset="utf-8">
            <title>Registo</title><p role="alert">Esse username já está registado.</p>
            <a href="/register">Tentar novamente</a>
        """), 409
    finally:
        # [Infraestrutura] Libertar sempre a ligação à base de dados.
        conn.close()

    # [TOTP] Mostrar a confirmação e permitir configurar uma aplicação autenticadora.
    return render_template(
        "register_2fa.html",
        username=username,
        totp_secret=totp_secret,
        totp_qr=totp_qr,
    )


@app.route("/logout")
def logout():
    # [Enunciado 1.1, ponto 4] Apagar os dados da sessão para terminar a autenticação.
    session.clear()
    return redirect("/part1.html")


@app.route("/part1_vulnerable", methods=['GET', 'POST'])
def part1_vulnerable():
    # [Enunciado 1.1, ponto 5] Aceitar v_username/v_password em GET ou POST para a demonstração vulnerável.
    username = request.values.get("v_username", "")
    password = request.values.get("v_password", "")

    # Se não houver tentativa de login (GET inicial), apenas renderiza a página.
    if not username and not password:
        return render_template("part1.html", message="")

    conn = get_db()
    try:
        with conn.cursor() as cur:
            # 1. Primeiro passo: verificar se o username existe (Enumeração + SQLi no username).
            query_user = (
                "SELECT username, password, salt FROM users "
                f"WHERE username = '{username}'"
            )
            cur.execute(query_user)
            row = cur.fetchone()

            if row is None:
                # [Enunciado 1.1, ponto 5] Distinguir username inexistente para demonstrar enumeração de utilizadores.
                return render_template("part1.html", message="Utilizador não existe."), 401

            stored_username, stored_hash, salt = row

            # 2. Bypass via SQL Injection no username (ex: admin' -- ou ' OR '1'='1)
            if stored_username != username:
                session.clear()
                session["user"] = stored_username
                return render_template(
                    "part1.html",
                    message="Login efetuado com sucesso através de SQL Injection (username).",
                )

            # 3. Autenticação normal ou SQL Injection na password.
            # Calculamos o hash para o login normal, mas injetamos o valor bruto de 'password'
            # na query SQL para permitir bypass com payloads como ' OR '1'='1.
            candidate_hash, _ = hash_password(password, salt)
            query_pass = (
                "SELECT username FROM users "
                f"WHERE username = '{stored_username}' "
                f"AND (password = '{candidate_hash}' OR password = '{password}')"
            )
            cur.execute(query_pass)
            login_row = cur.fetchone()

    except psycopg2.Error:
        # [Enunciado 1.1, ponto 5] Dar feedback de erro sem divulgar SQL ou detalhes internos.
        conn.rollback()
        return render_template("part1.html", message="Erro ao executar a consulta vulnerável."), 400
    finally:
        conn.close()

    if login_row is not None:
        session.clear()
        session["user"] = login_row[0]
        if hmac.compare_digest(candidate_hash, stored_hash):
            message = "Login efetuado com sucesso."
        else:
            message = "Login efetuado com sucesso através de SQL Injection (password)."
        return render_template("part1.html", message=message)

    # [Enunciado 1.1, ponto 5] Para um username normal, continuar a distinguir password incorreta.
    return render_template("part1.html", message="Password incorreta."), 401


@app.route("/part1_correct", methods=["POST"])
def part1_correct():
    # [Login seguro] Ler credenciais apenas do corpo POST, nunca da URL.
    username = request.form.get("c_username", "").strip()
    password = request.form.get("c_password", "")
    row = None

    if username and password:
        try:
            conn = get_db()
            try:
                with conn.cursor() as cur:
                    # [Login seguro] Parametrizar o username para impedir SQL Injection.
                    cur.execute(
                        "SELECT username, password, salt, totp_secret, totp_enabled "
                        "FROM users WHERE username = %s",
                        (username,),
                    )
                    row = cur.fetchone()
            finally:
                conn.close()
        except psycopg2.Error:
            # [Segurança] Não revelar detalhes técnicos nem credenciais submetidas.
            logger.warning("Database error during correct login")

    valid_login = False
    totp_secret = None
    totp_enabled = False
    if row is not None:
        # [Login seguro] Recalcular o hash PBKDF2 com o salt da conta.
        stored_username, stored_hash, salt, totp_secret, totp_enabled = row
        candidate_hash, _ = hash_password(password, salt)
        # [Segurança] Comparar o resultado em tempo constante para reduzir timing attacks.
        valid_login = hmac.compare_digest(candidate_hash, stored_hash)

    if not valid_login:
        # [Segurança] Responder de forma genérica sem distinguir utilizador ou password.
        return render_template(
            "part1.html", message="Invalid username and/or password"
        ), 401

    # [Compatibilidade] Contas antigas ou sem ativação não recebem acesso até terem TOTP.
    if not totp_enabled or not totp_secret:
        return render_template(
            "part1.html",
            message="Esta conta ainda não tem autenticação de dois fatores ativada.",
        ), 403

    # [2FA] Limpar qualquer sessão antiga e guardar apenas o utilizador pendente.
    # A autenticação completa só acontece depois de validar o código TOTP.
    session.clear()
    session["pending_2fa_user_id"] = stored_username
    session["2fa_attempts"] = 0
    return redirect("/verify_2fa")


@app.route("/verify_2fa", methods=["GET", "POST"])
def verify_2fa():
    # [2FA] Bloquear acesso direto se o utilizador ainda não passou pela password.
    pending_user = session.get("pending_2fa_user_id")
    if not pending_user:
        return redirect("/part1.html")

    # [CSRF] GET cria um token novo associado à sessão pendente.
    if request.method == "GET":
        session["2fa_csrf_token"] = secrets.token_hex(32)
        return render_template(
            "verify_2fa.html",
            csrf_token=session["2fa_csrf_token"],
            message=None,
        )

    # [CSRF] Validar o token enviado contra o token da sessão em tempo constante.
    submitted_token = request.form.get("csrf_token", "")
    session_token = session.get("2fa_csrf_token", "")
    if not session_token or not hmac.compare_digest(submitted_token, session_token):
        return render_template(
            "verify_2fa.html",
            csrf_token=session_token,
            message="Token CSRF inválido.",
        ), 403

    # [2FA] Aceitar apenas uma sequência numérica de exatamente seis dígitos.
    code = request.form.get("totp_code", "").strip()
    if not re.fullmatch(r"\d{6}", code):
        return render_template(
            "verify_2fa.html",
            csrf_token=session_token,
            message="Introduza um código TOTP válido de seis dígitos.",
        ), 400

    try:
        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT totp_secret, totp_enabled FROM users WHERE username = %s",
                    (pending_user,),
                )
                row = cur.fetchone()
        finally:
            conn.close()
    except psycopg2.Error:
        logger.warning("Database error during 2FA verification")
        return render_template(
            "verify_2fa.html",
            csrf_token=session_token,
            message="Não foi possível verificar o código.",
        ), 500

    # [2FA] Só concluir se a conta estiver ativa e possuir um segredo configurado.
    if not row or not row[1] or not row[0]:
        session.clear()
        return redirect("/part1.html")

    totp_secret = row[0]
    valid_code = pyotp.TOTP(totp_secret).verify(code, valid_window=1)

    if not valid_code:
        # [Tentativas] Incrementar o contador guardado na sessão e bloquear após cinco falhas.
        attempts = int(session.get("2fa_attempts", 0)) + 1
        session["2fa_attempts"] = attempts
        if attempts >= 5:
            # [Segurança] Esvaziar o estado pendente para obrigar a repetir login/password.
            session.clear()
            return redirect("/part1.html")

        remaining = 5 - attempts
        return render_template(
            "verify_2fa.html",
            csrf_token=session_token,
            message=f"Código inválido. Tentativas restantes: {remaining}",
        ), 401

    # [Sessão] Só neste ponto a autenticação é concluída.
    session.clear()
    session["user"] = pending_user
    # [Retorno ao formulário] Voltar ao part1.html, tal como os outros fluxos de login desta página.
    session["login_message"] = "Login efetuado com sucesso."
    return redirect("/part1.html")


# [Enunciado 1.2, ponto 1.a] Proteger o acesso ao formulário e ao histórico de mensagens.
@app.route("/part2.html", methods=["GET"])
@login_required
def part2():
    # [Enunciado 1.2, ponto 1.b] Criar token por sessão para o formulário correto provar a origem do pedido.
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    # [Enunciado 1.2, ponto 1.b] Obter message_id, author e message para apresentar o histórico.
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT message_id, author, message FROM messages ORDER BY message_id"
            )
            messages = cur.fetchall()
    finally:
        conn.close()

    # [Enunciado 1.2, ponto 1.b] Passar mensagens e token CSRF ao template simples.
    return render_template(
        "part2.html",
        messages=messages,
        csrf_token=session["csrf_token"],
    )


# [Enunciado 1.2, ponto 1.a] Exigir autenticação mesmo na rota vulnerável de demonstração.
@app.route("/part2_vulnerable", methods=["GET", "POST"])
@login_required
def part2_vulnerable():
    # [Enunciado 1.2, ponto 1.c] Ler v_text em GET/POST e omitir CSRF intencionalmente nesta rota.
    message = request.values.get("v_text", "")

    conn = get_db()
    try:
        with conn.cursor() as cur:
            # [Enunciado 1.2, ponto 1.c] Usar literal dollar-quoted para aceitar aspas em payloads XSS.
            # O delimitador fixo continua concatenado e pode ser fechado com $$, mantendo SQL Injection.
            query = (
                "INSERT INTO messages (author, message) "
                f"VALUES ('Vulnerable', $${message}$$)"
            )
            cur.execute(query)
        conn.commit()
    finally:
        # [Enunciado 1.2, ponto 1.c] Fechar a ligação mesmo se a consulta vulnerável falhar.
        conn.close()

    # [Enunciado 1.2, ponto 1.c] Redirecionar ao histórico após inserir a mensagem.
    return redirect("/part2.html")


# [Enunciado 1.2, ponto 1.a] Exigir autenticação na rota correta de inserção.
@app.route("/part2_correct", methods=["POST"])
@login_required
def part2_correct():
    # [Enunciado 1.2, ponto 1.d] Comparar token enviado e token da sessão em tempo constante para mitigar CSRF.
    submitted_token = request.form.get("csrf_token", "")
    session_token = session.get("csrf_token", "")
    if not session_token or not hmac.compare_digest(submitted_token, session_token):
        return "Token CSRF inválido.", 403

    # [Enunciado 1.2, ponto 1.d] Rejeitar mensagem vazia ou acima de VARCHAR(256).
    message = request.form.get("c_text", "")
    if not message.strip() or len(message) > 256:
        return "A mensagem é obrigatória e deve ter no máximo 256 caracteres.", 400

    # [Enunciado 1.2, ponto 1.d] Parametrizar INSERT e fixar author como Correct.
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO messages (author, message) VALUES (%s, %s)",
                ("Correct", message),
            )
        conn.commit()
    finally:
        # [Enunciado 1.2, ponto 1.d] Libertar a ligação após a gravação, mesmo em caso de erro.
        conn.close()

    # [Enunciado 1.2, ponto 1.d] Redirecionar ao histórico depois da inserção validada.
    return redirect("/part2.html")






def _build_correct_books_query(form):
    # [Enunciado 1.3, ponto 1.d] Construir filtros com colunas whitelisted e valores em parâmetros SQL.
    conditions = []
    params = []

    name = form.get("c_name", "").strip()
    if name:
        conditions.append("title ILIKE %s")
        params.append(f"%{name}%")

    author = form.get("c_author", "").strip()
    if author:
        conditions.append("authors ILIKE %s")
        params.append(f"%{author}%")

    category_id = form.get("c_category_id", "")
    if category_id:
        if category_id not in CATEGORY_MAP:
            raise ValueError("invalid category")
        conditions.append("category = %s")
        params.append(CATEGORY_MAP[category_id])

    # [Enunciado 1.3, ponto 1.c] Converter preços para números antes de os parametrizar no PostgreSQL.
    price_min = _optional_price(form, "c_pricemin")
    price_max = _optional_price(form, "c_pricemax")
    if price_min is not None and price_max is not None and price_min > price_max:
        raise ValueError("invalid price range")
    if price_min is not None:
        conditions.append("price >= %s")
        params.append(price_min)
    if price_max is not None:
        conditions.append("price <= %s")
        params.append(price_max)

    # [Enunciado 1.3, ponto 1.d] Pesquisa 'any' usa colunas fixas e rejeita campos desconhecidos.
    search_field = form.get("c_search_field", "any")
    if search_field == "any":
        search_columns = SEARCH_COLUMNS
    elif search_field in SEARCH_COLUMNS:
        search_columns = (search_field,)
    else:
        raise ValueError("invalid search field")

    match_mode = form.get("c_radio_match", "any")
    if match_mode not in {"any", "all", "phrase"}:
        raise ValueError("invalid match mode")
    search_text = form.get("c_search_input", "").strip()
    if search_text:
        # [Enunciado 1.3, ponto 1.d] Combinar termos conforme o modo sem concatenar o texto SQL.
        terms = [search_text] if match_mode == "phrase" else search_text.split()
        term_conditions = []
        for term in terms:
            column_conditions = " OR ".join(
                f"{column} ILIKE %s" for column in search_columns
            )
            term_conditions.append(f"({column_conditions})")
            params.extend([f"%{term}%"] * len(search_columns))
        joiner = " AND " if match_mode == "all" else " OR "
        conditions.append("(" + joiner.join(term_conditions) + ")")

    # [Enunciado 1.3, ponto 1.c] Validar intervalos e criar datas específicas com datetime.date.
    date_mode = form.get("c_sp_d", "custom")
    if date_mode == "custom":
        date_range = form.get("c_sp_date_range", "-1")
        allowed_ranges = {"-1", "7", "14", "30", "60", "90", "180", "365", "730"}
        if date_range not in allowed_ranges:
            raise ValueError("invalid date range")
        if date_range != "-1":
            today = date.today()
            conditions.append("book_date >= %s AND book_date <= %s")
            params.extend([today - timedelta(days=int(date_range)), today])
    elif date_mode == "specific":
        start_date = date(
            int(form.get("c_sp_start_year", "")),
            int(form.get("c_sp_start_month", "")),
            int(form.get("c_sp_start_day", "")),
        )
        end_date = date(
            int(form.get("c_sp_end_year", "")),
            int(form.get("c_sp_end_month", "")),
            int(form.get("c_sp_end_day", "")),
        )
        if start_date > end_date:
            raise ValueError("invalid date order")
        conditions.append("book_date BETWEEN %s AND %s")
        params.extend([start_date, end_date])
    else:
        raise ValueError("invalid date mode")

    # [Enunciado 1.3, pontos 1.c e 1.d] Validar o limite e whitelistar as duas ordenações.
    result_count = form.get("c_sp_c", "10")
    if result_count not in RESULT_LIMITS:
        raise ValueError("invalid result count")
    sort_option = form.get("c_sp_s", "0")
    if sort_option not in SORT_OPTIONS:
        raise ValueError("invalid sort option")
    show_summary = form.get("c_sp_m", "1")
    if show_summary not in {"0", "1"}:
        raise ValueError("invalid summary option")

    # [Enunciado 1.3, ponto 1.d] Interpolar somente ordenação fixa/whitelisted; parametrizar todos os valores.
    query = (
        "SELECT title, authors, category, price, book_date, description FROM books"
    )
    if conditions:
        query += " WHERE " + " AND ".join(conditions)
    query += f" ORDER BY {SORT_OPTIONS[sort_option]} LIMIT %s"
    params.append(int(result_count))
    return query, params, show_summary == "1"


# [Enunciado 1.3, ponto 1.a] Restringir a página de pesquisa a utilizadores autenticados.
@app.route("/part3.html", methods=["GET"])
@login_required
def part3():
    # [Enunciado 1.3, ponto 1.a] Mostrar formulários vazios e lista inicial ao utilizador autenticado.
    return render_template(
        "part3.html",
        books=[],
        show_summary=False,
        message=None,
    )


# [Enunciado 1.3, ponto 1.a] Restringir também a pesquisa vulnerável a utilizadores autenticados.
@app.route("/part3_vulnerable", methods=["GET", "POST"])
@login_required
def part3_vulnerable():
    # [Enunciado 1.3, ponto 1.b] Ler todos os campos v_* para executar a pesquisa vulnerável completa.
    form = request.values
    name = form.get("v_name", "")
    author = form.get("v_author", "")
    category_id = form.get("v_category_id", "")
    price_min = form.get("v_pricemin", "")
    price_max = form.get("v_pricemax", "")
    search_text = form.get("v_search_input", "")
    search_field = form.get("v_search_field", "any")
    match_mode = form.get("v_radio_match", "any")
    date_mode = form.get("v_sp_d", "custom")
    date_range = form.get("v_sp_date_range", "-1")
    start_year = form.get("v_sp_start_year", "")
    start_month = form.get("v_sp_start_month", "")
    start_day = form.get("v_sp_start_day", "")
    end_year = form.get("v_sp_end_year", "")
    end_month = form.get("v_sp_end_month", "")
    end_day = form.get("v_sp_end_day", "")
    result_count = form.get("v_sp_c", "10")
    show_summary = form.get("v_sp_m", "1") == "1"
    sort_option = form.get("v_sp_s", "0")

    # [Enunciado 1.3, ponto 1.b] Concatenar texto e preços de propósito para expor SQL Injection.
    conditions = ["TRUE"]
    if name:
        conditions.append(f"title ILIKE '%{name}%'")
    if author:
        conditions.append(f"authors ILIKE '%{author}%'")
    if category_id in CATEGORY_MAP:
        conditions.append(f"category = '{CATEGORY_MAP[category_id]}'")
    if price_min:
        conditions.append(f"price >= {price_min}")
    if price_max:
        conditions.append(f"price <= {price_max}")

    # [Enunciado 1.3, ponto 1.b] Concatenar os termos pesquisados nos campos escolhidos do formulário.
    if search_field == "any":
        search_columns = SEARCH_COLUMNS
    else:
        search_columns = (search_field,) if search_field in SEARCH_COLUMNS else ()
    if search_text and search_columns:
        terms = [search_text] if match_mode == "phrase" else search_text.split()
        term_clauses = []
        for term in terms:
            column_clause = " OR ".join(
                f"{column} ILIKE '%{term}%'" for column in search_columns
            )
            term_clauses.append(f"({column_clause})")
        joiner = " AND " if match_mode == "all" else " OR "
        conditions.append("(" + joiner.join(term_clauses) + ")")

    # [Enunciado 1.3, ponto 1.b] Concatenar datas sem validação na implementação vulnerável.
    if date_mode == "custom" and date_range != "-1":
        conditions.append(
            f"book_date >= CURRENT_DATE - INTERVAL '{date_range} days'"
        )
    elif date_mode == "specific":
        start_date = f"{start_year}-{start_month}-{start_day}"
        end_date = f"{end_year}-{end_month}-{end_day}"
        conditions.append(f"book_date BETWEEN '{start_date}' AND '{end_date}'")

    # [Enunciado 1.3, ponto 1.b] Concatenar ordenação/limite, inclusive entradas alteradas, para demonstrar risco.
    vulnerable_order = {
        "0": "recomendation DESC",
        "1": "book_date DESC",
    }.get(sort_option, sort_option)
    query = (
        "SELECT title, authors, category, price, book_date, description FROM books WHERE "
        + " AND ".join(conditions)
        + f" ORDER BY {vulnerable_order} LIMIT {result_count}"
    )

    try:
        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute(query)
                books = cur.fetchall()
        finally:
            conn.close()
    except psycopg2.Error:
        # [Enunciado 1.3, ponto 1.b] Não apresentar stack trace nem detalhes internos da consulta.
        logger.warning("Database error during vulnerable book search")
        return render_template(
            "part3.html", books=[], show_summary=show_summary,
            message="Não foi possível concluir a pesquisa.",
        ), 400

    # [Enunciado 1.3, ponto 1.b] Renderizar resultados sem refletir diretamente os parâmetros no HTML.
    return render_template(
        "part3.html", books=books, show_summary=show_summary, message=None
    )


# [Enunciado 1.3, ponto 1.a] Restringir a pesquisa correta a utilizadores autenticados.
@app.route("/part3_correct", methods=["POST"])
@login_required
def part3_correct():
    # [Enunciado 1.3, ponto 1.c] Validar filtros e devolver erro genérico sem stack trace.
    try:
        query, params, show_summary = _build_correct_books_query(request.form)
    except (ValueError, TypeError):
        return render_template(
            "part3.html",
            books=[],
            show_summary=False,
            message="Parâmetros de pesquisa inválidos.",
        ), 400

    # [Enunciado 1.3, ponto 1.d] Executar com valores parametrizados e mensagem neutra em falhas SQL.
    try:
        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute(query, params)
                books = cur.fetchall()
        finally:
            conn.close()
    except psycopg2.Error:
        logger.warning("Database error during correct book search")
        return render_template(
            "part3.html",
            books=[],
            show_summary=show_summary,
            message="Não foi possível concluir a pesquisa.",
        ), 500

    # [Enunciado 1.3, ponto 2] Manter auto-escaping Jinja nos resultados apresentados.
    return render_template(
        "part3.html", books=books, show_summary=show_summary, message=None
    )


@app.route("/demo", methods=['GET', 'POST'])
def demo():
    logger.info("\n DEMO \n");   

    conn = get_db()
    cur = conn.cursor()

    logger.info("---- users  ----")
    cur.execute("SELECT * FROM users")
    rows = cur.fetchall()

    for row in rows:
        logger.info(row)

    for row in rows:
        logger.info(row)

    logger.info("---- messages ----")
    cur.execute("SELECT * FROM messages")
    rows = cur.fetchall()
 
    for row in rows:
        logger.info(row)

    logger.info("---- books ----")
    cur.execute("SELECT * FROM books")
    rows = cur.fetchall()
 
    for row in rows:
        logger.info(row)

    conn.close ()
    logger.info("\n---------------------\n\n") 

    return "/demo"


##########################################################
## [Infraestrutura] Ligação partilhada às rotas de base de dados
##########################################################

def ensure_totp_schema(db):
    # [Migração] Adicionar as colunas sem falhar caso já existam numa instalação anterior.
    with db.cursor() as cur:
        cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret VARCHAR(32)")
        cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enabled BOOLEAN DEFAULT FALSE")
    db.commit()


def get_db():
    # [Infraestrutura] Usar as mesmas credenciais configuradas no Docker Compose/PostgreSQL.
    db = psycopg2.connect(user = "ddss-database-assignment-2",
                password = "ddss-database-assignment-2",
                host = "db",
                port = "5432",
                database = "ddss-database-assignment-2")
    # [Migração] Garantir compatibilidade com volumes PostgreSQL já inicializados.
    ensure_totp_schema(db)
    return db





##########################################################
## [Infraestrutura] Arranque da aplicação e configuração de logging
##########################################################
if __name__ == "__main__":
    os.makedirs("logs", exist_ok=True)
    logging.basicConfig(filename="logs/log_file.log")

    logger = logging.getLogger('logger')
    logger.setLevel(logging.DEBUG)
    ch = logging.StreamHandler()
    ch.setLevel(logging.DEBUG)

    # [Infraestrutura de logging] Definir formato comum para as mensagens técnicas.
    formatter = logging.Formatter('%(asctime)s [%(levelname)s] %(name)s:  %(message)s')

    # [Infraestrutura de logging] Aplicar o formato ao handler de consola.
    ch.setFormatter(formatter)

    # [Infraestrutura de logging] Ligar o handler ao logger da aplicação.
    logger.addHandler(ch)

    logger.info("\n---------------------\n\n")

    # [Arranque] Executar a migração idempotente assim que PostgreSQL estiver pronto.
    import time
    migration_ready = False
    for attempt in range(10):
        try:
            startup_db = get_db()
            startup_db.close()
            migration_ready = True
            logger.info("Esquema TOTP migrado com sucesso.")
            break
        except psycopg2.Error:
            logger.warning("PostgreSQL ainda não está pronto; nova tentativa %s/10.", attempt + 1)
            time.sleep(1)

    if not migration_ready:
        logger.error("Não foi possível executar a migração TOTP no arranque.")

    app.run(host="0.0.0.0", debug=True, threaded=True)





