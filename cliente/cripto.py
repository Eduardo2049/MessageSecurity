"""Funções criptográficas do mensageiro (sem rede, testáveis com pytest).

Todas as operações usam a biblioteca cryptography: nenhum algoritmo é implementado à mão.
O objetivo é combinar corretamente X25519, HKDF, AES-256-GCM, Ed25519, ECDSA, scrypt e X.509.
"""
import base64
import binascii
import datetime as dt
import hashlib
import json
import os

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.x509.oid import NameOID

PROTOCOLO = "mensageiro-v1"
ERRO_ABRIR_CHAVES = "não foi possível abrir as chaves: senha incorreta ou arquivo inválido"


class ErroChaves(Exception):
    """Falha ao abrir o arquivo de chaves (mensagem única: não revela qual parte falhou)."""


# =========================================================================== utilitários

def b64(dados: bytes) -> str:
    return base64.b64encode(dados).decode("ascii")


def unb64(texto: str) -> bytes:
    return base64.b64decode(texto, validate=True)


def canonico(obj: dict) -> bytes:
    """JSON determinístico: mesmos dados -> mesmos bytes. Usado para assinar, verificar e como AAD.
    Os campos são só strings e inteiros, então remetente e destinatário geram bytes idênticos."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def impressao_digital(ed25519_pub: bytes, x25519_pub: bytes) -> str:
    """SHA-256 das duas chaves públicas: o que fica fixado na primeira utilização."""
    return hashlib.sha256(ed25519_pub + x25519_pub).hexdigest()


# ============================================== Etapa 4: chaves do usuário e proteção em repouso

def gerar_chaves() -> dict:
    """Os três pares do usuário: P-256 (certificado/mTLS), Ed25519 (assinatura) e X25519 (troca de chaves)."""
    return {
        "p256": ec.generate_private_key(ec.SECP256R1()),
        "ed25519": Ed25519PrivateKey.generate(),
        "x25519": X25519PrivateKey.generate(),
    }


def gerar_csr(usuario: str, chave_p256) -> bytes:
    """CSR em PEM com CN=<usuario>, assinado com a chave P-256 (prova de posse)."""
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, usuario)]))
        .sign(chave_p256, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM)


def exportar_chaves(chaves: dict) -> dict:
    """Chaves privadas -> base64, para guardar dentro do arquivo cifrado."""
    return {
        "p256": b64(chaves["p256"].private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())),
        "ed25519": b64(chaves["ed25519"].private_bytes_raw()),
        "x25519": b64(chaves["x25519"].private_bytes_raw()),
    }


def importar_chaves(segredos: dict) -> dict:
    """Inverso de exportar_chaves()."""
    return {
        "p256": serialization.load_der_private_key(unb64(segredos["p256"]), password=None),
        "ed25519": Ed25519PrivateKey.from_private_bytes(unb64(segredos["ed25519"])),
        "x25519": X25519PrivateKey.from_private_bytes(unb64(segredos["x25519"])),
    }


def _chave_da_senha(senha: str, sal: bytes) -> bytes:
    # scrypt com n = 2^15, r = 8, p = 1 (um objeto Scrypt só deriva uma vez)
    return Scrypt(salt=sal, length=32, n=2**15, r=8, p=1).derive(senha.encode("utf-8"))


def proteger(usuario: str, senha: str, segredos: dict) -> dict:
    """Cifra os segredos com AES-256-GCM; chave derivada da senha por scrypt; AAD = identificador do usuário."""
    sal, nonce = os.urandom(16), os.urandom(12)
    claro = json.dumps(segredos).encode("utf-8")
    cifrado = AESGCM(_chave_da_senha(senha, sal)).encrypt(nonce, claro, usuario.encode("utf-8"))
    return {
        "versao": 1,
        "kdf": {"nome": "scrypt", "n": 2**15, "r": 8, "p": 1, "sal": b64(sal)},
        "cifra": "AES-256-GCM",
        "nonce": b64(nonce),
        "cifrado": b64(cifrado),
    }


def abrir(usuario: str, senha: str, caminho: str) -> dict:
    """Inverso de proteger(). Senha errada, arquivo ausente ou corrompido: sempre a mesma mensagem."""
    try:
        with open(caminho, "r", encoding="utf-8") as f:
            arquivo = json.load(f)
        chave = _chave_da_senha(senha, unb64(arquivo["kdf"]["sal"]))
        claro = AESGCM(chave).decrypt(unb64(arquivo["nonce"]), unb64(arquivo["cifrado"]), usuario.encode("utf-8"))
        return json.loads(claro)
    except (OSError, ValueError, KeyError, TypeError, InvalidTag, binascii.Error):
        raise ErroChaves(ERRO_ABRIR_CHAVES) from None


def certificado_confere(cert_pem: bytes, chave_p256) -> bool:
    """O certificado emitido pela AC corresponde à chave P-256 do usuário?"""
    publica = x509.load_pem_x509_certificate(cert_pem).public_key()
    formato = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return publica.public_bytes(*formato) == chave_p256.public_key().public_bytes(*formato)


def dados_vinculo(usuario: str, ed25519_pub: bytes, x25519_pub: bytes) -> bytes:
    """O que a chave do certificado assina para vincular as chaves Ed25519 e X25519 a ele."""
    return f"{PROTOCOLO}|vinculo|{usuario}|".encode("utf-8") + ed25519_pub + x25519_pub


def montar_pacote(usuario: str, chaves: dict, cert_pem: bytes, agora: dt.datetime | None = None) -> dict:
    """Pacote público: chaves Ed25519 e X25519, certificado, data, vínculo (ECDSA) e assinatura (Ed25519)."""
    ed_pub = chaves["ed25519"].public_key().public_bytes_raw()
    x_pub = chaves["x25519"].public_key().public_bytes_raw()
    agora = agora or dt.datetime.now(dt.timezone.utc)
    pacote = {
        "usuario": usuario,
        "ed25519_pub": b64(ed_pub),
        "x25519_pub": b64(x_pub),
        "certificado": cert_pem.decode("ascii"),
        "publicado_em": agora.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "vinculo": b64(chaves["p256"].sign(dados_vinculo(usuario, ed_pub, x_pub), ec.ECDSA(hashes.SHA256()))),
    }
    pacote["assinatura"] = b64(chaves["ed25519"].sign(canonico(pacote)))
    return pacote
