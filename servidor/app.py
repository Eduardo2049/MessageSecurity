"""Servidor do mensageiro — Etapa 1: só responde que está no ar."""
from flask import Flask

app = Flask(__name__)


@app.get("/saude")
def saude():
    return {"status": "ok"}