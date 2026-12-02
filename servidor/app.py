"""Servidor do mensageiro.

A identidade do usuário vem do proxy (mTLS), pelos cabeçalhos X-SSL-*.
Qualquer requisição sem verificação SUCCESS do proxy é recusada.
"""
from flask import Flask, abort, g, jsonify, request
from werkzeug.exceptions import HTTPException

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024  # 1 MB por requisição
app.json.ensure_ascii = False  # mensagens de erro com acentos legíveis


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
