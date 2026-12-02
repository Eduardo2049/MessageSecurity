"""Conexão HTTPS com autenticação mútua (mTLS) até o proxy.

O requests não aceita chave privada protegida por senha no parâmetro cert=.
Por isso montamos um ssl.SSLContext próprio e o entregamos ao requests por um HTTPAdapter.
A chave P-256 do usuário é gravada só por um instante, cifrada com uma senha descartável,
num diretório em memória (/dev/shm), e apagada logo após ser carregada.
"""
import os
import socket
import ssl
import tempfile
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    PrivateFormat,
)

URL = os.environ.get("MENSAGEIRO_URL", "https://mensageiro.lab:8443")
RAIZ = os.environ.get("MENSAGEIRO_RAIZ", "/publico/raiz.pem")


class AdaptadorMTLS(HTTPAdapter):
    """HTTPAdapter que usa um SSLContext já configurado (TLS 1.3 + certificado do cliente)."""

    def __init__(self, contexto: ssl.SSLContext, **kwargs):
        self.contexto = contexto
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        kwargs["ssl_context"] = self.contexto
        return super().init_poolmanager(*args, **kwargs)


def contexto_tls(cert_pem: bytes | None = None, chave_privada=None) -> ssl.SSLContext:
    """Contexto que confia só na AC raiz do projeto, exige TLS 1.3 e, se houver, apresenta o certificado."""
    contexto = ssl.create_default_context(cafile=RAIZ)
    contexto.minimum_version = ssl.TLSVersion.TLSv1_3
    if cert_pem is not None:
        senha = os.urandom(32).hex().encode()  # descartável, só para este carregamento
        chave_pem = chave_privada.private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(senha)
        )
        pasta = "/dev/shm" if os.path.isdir("/dev/shm") else None  # memória, não disco
        with tempfile.TemporaryDirectory(dir=pasta) as d:
            caminho_cert, caminho_chave = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
            with open(caminho_cert, "wb") as f:
                f.write(cert_pem)
            with open(caminho_chave, "wb") as f:
                f.write(chave_pem)
            contexto.load_cert_chain(caminho_cert, caminho_chave, password=senha)
    return contexto


def sessao(cert_pem: bytes | None = None, chave_privada=None) -> requests.Session:
    """Sessão do requests pronta para falar com o proxy (com ou sem certificado de cliente)."""
    s = requests.Session()
    s.trust_env = False  # ignora variáveis de proxy HTTP do ambiente
    s.mount("https://", AdaptadorMTLS(contexto_tls(cert_pem, chave_privada)))
    s.verify = RAIZ
    return s


def versao_tls(cert_pem: bytes | None = None, chave_privada=None) -> str:
    """Abre uma conexão TLS com o proxy e devolve a versão negociada (ex.: 'TLSv1.3')."""
    destino = urlparse(URL)
    contexto = contexto_tls(cert_pem, chave_privada)
    with socket.create_connection((destino.hostname, destino.port or 443), timeout=5) as bruto:
        with contexto.wrap_socket(bruto, server_hostname=destino.hostname) as tls:
            return tls.version()
