"""Servidor do mensageiro.

Só armazena e entrega dados públicos (pacotes de chaves) ou cifrados (envelopes).
Não possui nenhuma chave capaz de decifrar ou assinar mensagens.
A identidade do usuário vem do proxy (mTLS), pelos cabeçalhos X-SSL-*;
qualquer requisição sem verificação SUCCESS do proxy é recusada.
"""
import json
import os
import sqlite3
import time

from flask import Flask, abort, g, jsonify, request
from werkzeug.exceptions import HTTPException

BANCO = os.environ.get("BANCO", "/dados/mensageiro.db")

ESQUEMA = """
CREATE TABLE IF NOT EXISTS chaves (
    usuario TEXT PRIMARY KEY,
    pacote  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS mensagens (
    id          TEXT PRIMARY KEY,
    para        TEXT NOT NULL,
    envelope    TEXT NOT NULL,
    recebido_em INTEGER NOT NULL
);
"""

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024  # 1 MB por requisição
app.json.ensure_ascii = False  # mensagens de erro com acentos legíveis


# ---------------------------------------------------------------- banco de dados

def criar_tabelas() -> None:
    os.makedirs(os.path.dirname(BANCO) or ".", exist_ok=True)
    with sqlite3.connect(BANCO) as conexao:
        conexao.executescript(ESQUEMA)


def db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(BANCO)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def fechar_db(_erro):
    conexao = g.pop("db", None)
    if conexao is not None:
        conexao.close()


# ------------------------------------------------------- autenticação (via proxy)

ROTAS_LIVRES = {"saude"}  # usada só para checar o contêiner pela rede interna


@app.before_request
def exigir_mtls():
    if request.endpoint in ROTAS_LIVRES:
        return
    if request.headers.get("X-SSL-Verify") != "SUCCESS":
        abort(403, "certificado de cliente não verificado pelo proxy")
    dn = request.headers.get("X-SSL-Subject", "")  # ex.: "CN=alice"
    cn = next((p.strip()[3:] for p in dn.split(",") if p.strip().startswith("CN=")), None)
    if not cn:
        abort(403, "certificado sem nome comum (CN)")
    g.usuario = cn


@app.errorhandler(HTTPException)
def erro_json(e: HTTPException):
    return jsonify(erro=e.description), e.code


# ------------------------------------------------------------------------- rotas

@app.get("/saude")
def saude():
    return {"status": "ok"}


@app.get("/eu")
def eu():
    """Mostra a identidade que o servidor recebeu do proxy."""
    return {"usuario": g.usuario, "serial": request.headers.get("X-SSL-Serial")}


# --- diretório de chaves públicas (Etapa 4)

@app.post("/chaves")
def publicar_chaves():
    pacote = request.get_json(silent=True)
    if not isinstance(pacote, dict):
        abort(400, "pacote JSON inválido")
    if pacote.get("usuario") != g.usuario:
        abort(403, "o identificador do pacote difere do certificado apresentado")
    db().execute(
        "INSERT INTO chaves (usuario, pacote) VALUES (?, ?) "
        "ON CONFLICT(usuario) DO UPDATE SET pacote = excluded.pacote",
        (g.usuario, json.dumps(pacote)),
    )
    db().commit()
    return {"publicado": g.usuario}, 201


@app.get("/chaves")
def listar_chaves():
    linhas = db().execute("SELECT usuario FROM chaves ORDER BY usuario").fetchall()
    return {"usuarios": [linha["usuario"] for linha in linhas]}


@app.get("/chaves/<usuario>")
def obter_chaves(usuario: str):
    linha = db().execute("SELECT pacote FROM chaves WHERE usuario = ?", (usuario,)).fetchone()
    if linha is None:
        abort(404, f"usuário {usuario} não publicou chaves")
    return json.loads(linha["pacote"])


# --- caixas de entrada (Etapas 5 e 6)

@app.post("/mensagens")
def enviar_mensagem():
    envelope = request.get_json(silent=True)
    if not isinstance(envelope, dict) or not isinstance(envelope.get("cabecalho"), dict):
        abort(400, "envelope JSON inválido")
    cab = envelope["cabecalho"]
    if cab.get("de") != g.usuario:
        abort(403, "o remetente do cabeçalho difere do certificado apresentado")
    if not cab.get("id") or not cab.get("para"):
        abort(400, "cabeçalho sem id ou destinatário")
    try:
        db().execute(
            "INSERT INTO mensagens (id, para, envelope, recebido_em) VALUES (?, ?, ?, ?)",
            (cab["id"], cab["para"], json.dumps(envelope), int(time.time())),
        )
        db().commit()
    except sqlite3.IntegrityError:
        abort(409, "já existe um envelope com este id")
    return {"armazenado": cab["id"]}, 201


@app.get("/mensagens")
def caixa_de_entrada():
    linhas = db().execute(
        "SELECT envelope FROM mensagens WHERE para = ? ORDER BY recebido_em", (g.usuario,)
    ).fetchall()
    return {"envelopes": [json.loads(linha["envelope"]) for linha in linhas]}


@app.delete("/mensagens/<path:id_mensagem>")
def confirmar_recebimento(id_mensagem: str):
    cursor = db().execute(
        "DELETE FROM mensagens WHERE id = ? AND para = ?", (id_mensagem, g.usuario)
    )
    db().commit()
    if cursor.rowcount == 0:
        abort(404, "envelope não encontrado na sua caixa")
    return "", 204


criar_tabelas()
