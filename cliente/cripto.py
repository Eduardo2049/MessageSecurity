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
import time

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.x509.oid import NameOID
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

PROTOCOLO = "mensageiro-v1"
ERRO_ABRIR_CHAVES = "não foi possível abrir as chaves: senha incorreta ou arquivo inválido"


class ErroChaves(Exception):
    """Falha ao abrir o arquivo de chaves (mensagem única: não revela qual parte falhou)."""


class Recusa(Exception):
    """Pacote ou envelope recusado; a mensagem é curta e vai para o usuário."""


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


# =========================================================== Etapa 5: envio de ponta a ponta

def impressao_do_pacote(pacote: dict) -> str:
    """Impressão digital das chaves públicas de um pacote (para a fixação na primeira utilização)."""
    try:
        return impressao_digital(unb64(pacote["ed25519_pub"]), unb64(pacote["x25519_pub"]))
    except (KeyError, TypeError, ValueError, binascii.Error):
        raise Recusa("pacote de chaves malformado") from None


def _conferir_revogacao(cert: x509.Certificate, lcr: x509.CertificateRevocationList,
                        emissor: x509.Certificate, agora: dt.datetime) -> None:
    if not lcr.is_signature_valid(emissor.public_key()):
        raise Recusa("LCR com assinatura inválida")
    if lcr.next_update_utc is None or lcr.next_update_utc < agora:
        raise Recusa("LCR vencida")
    if lcr.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
        raise Recusa(f"certificado revogado ({cert.subject.rfc4514_string()})")


def validar_pacote(pacote: dict, esperado: str, raiz: x509.Certificate, intermediaria: x509.Certificate,
                   lcr_raiz: x509.CertificateRevocationList, lcr_intermediaria: x509.CertificateRevocationList,
                   agora: dt.datetime | None = None) -> tuple:
    """Valida o pacote sem confiar no servidor. Devolve (Ed25519PublicKey, X25519PublicKey).

    Confere: dono do pacote, cadeia até a AC raiz do projeto e validade, nome do certificado,
    revogação (LCR), vínculo das chaves com o certificado e assinatura do pacote.
    """
    agora = agora or dt.datetime.now(dt.timezone.utc)
    if not isinstance(pacote, dict) or pacote.get("usuario") != esperado:
        raise Recusa(f"o pacote não pertence a {esperado}")
    try:
        cert = x509.load_pem_x509_certificate(pacote["certificado"].encode("ascii"))
        ed_bytes, x_bytes = unb64(pacote["ed25519_pub"]), unb64(pacote["x25519_pub"])
        vinculo, assinatura = unb64(pacote["vinculo"]), unb64(pacote["assinatura"])
    except (KeyError, TypeError, ValueError, binascii.Error):
        raise Recusa("pacote de chaves malformado") from None

    # 1. cadeia até a AC raiz do projeto, validade e uso clientAuth
    try:
        PolicyBuilder().store(Store([raiz])).time(agora).build_client_verifier().verify(cert, [intermediaria])
    except VerificationError as erro:
        raise Recusa(f"certificado de {esperado} inválido: {erro}") from None

    # 2. o certificado é mesmo de quem diz ser
    nomes = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not nomes or nomes[0].value != esperado:
        raise Recusa(f"o certificado do pacote não é de {esperado}")

    # 3. revogação: o usuário na LCR da intermediária e a intermediária na LCR da raiz
    _conferir_revogacao(cert, lcr_intermediaria, intermediaria, agora)
    _conferir_revogacao(intermediaria, lcr_raiz, raiz, agora)

    # 4. vínculo: a chave do certificado assinou as chaves Ed25519 e X25519
    try:
        cert.public_key().verify(vinculo, dados_vinculo(esperado, ed_bytes, x_bytes), ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, TypeError):
        raise Recusa("o vínculo das chaves com o certificado não confere") from None

    # 5. assinatura Ed25519 do pacote inteiro
    ed_pub = Ed25519PublicKey.from_public_bytes(ed_bytes)
    sem_assinatura = {k: v for k, v in pacote.items() if k != "assinatura"}
    try:
        ed_pub.verify(assinatura, canonico(sem_assinatura))
    except InvalidSignature:
        raise Recusa("assinatura do pacote inválida") from None

    return ed_pub, X25519PublicKey.from_public_bytes(x_bytes)


def derivar_chave(segredo: bytes, sal: bytes, de: str, para: str) -> bytes:
    """HKDF-SHA256 -> 32 bytes; o info amarra a chave ao protocolo, ao remetente e ao destinatário."""
    info = f"{PROTOCOLO}|{de}|{para}".encode("utf-8")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=sal, info=info).derive(segredo)


def dados_assinados(cabecalho: dict, nonce: bytes, cifrado: bytes) -> bytes:
    """cabeçalho || nonce || cifrado, com o tamanho do cabeçalho na frente para não haver ambiguidade."""
    aad = canonico(cabecalho)
    return len(aad).to_bytes(4, "big") + aad + nonce + cifrado


def montar_envelope(de: str, para: str, texto: str, ed_priv_remetente: Ed25519PrivateKey,
                    x_pub_destinatario: X25519PublicKey, agora: int | None = None) -> dict:
    """Passos 3 a 8 do envio: chave efêmera, X25519, HKDF, cabeçalho, AES-256-GCM com AAD e Ed25519."""
    efemera = X25519PrivateKey.generate()                       # 3. par efêmero, só desta mensagem
    segredo = efemera.exchange(x_pub_destinatario)              # 4. segredo compartilhado
    sal = os.urandom(16)
    chave = derivar_chave(segredo, sal, de, para)               # 5. chave da mensagem
    cabecalho = {                                               # 6. cabeçalho (vai legível, mas autenticado)
        "versao": 1,
        "de": de,
        "para": para,
        "id": os.urandom(16).hex(),                            # 16 bytes aleatórios, seguro para URL
        "momento": int(agora if agora is not None else time.time()),
        "efemera_pub": b64(efemera.public_key().public_bytes_raw()),
        "sal": b64(sal),
    }
    nonce = os.urandom(12)
    cifrado = AESGCM(chave).encrypt(nonce, texto.encode("utf-8"), canonico(cabecalho))      # 7.
    assinatura = ed_priv_remetente.sign(dados_assinados(cabecalho, nonce, cifrado))       # 8.
    del chave, segredo, efemera   # o Python não garante apagar da memória; ver limitações no README
    return {"cabecalho": cabecalho, "nonce": b64(nonce), "cifrado": b64(cifrado), "assinatura": b64(assinatura)}


# ================================================== Etapa 6: recebimento e verificações

JANELA_PASSADO = 7 * 24 * 3600   # aceita mensagens de até 7 dias atrás
JANELA_FUTURO = 5 * 60           # e até 5 minutos no futuro (diferença de relógio)


def abrir_envelope(envelope: dict, eu: str, x_priv: X25519PrivateKey, ed_pub_remetente: Ed25519PublicKey,
                   ids_recebidos: set, agora: int | None = None) -> str:
    """Verificações 1 e 3 a 6 do recebimento, nesta ordem (a 2, o pacote do remetente, é feita antes).

    Levanta Recusa com o motivo; só decifra depois de conferir a assinatura.
    """
    agora = int(agora if agora is not None else time.time())
    try:
        cab = envelope["cabecalho"]
        de, para, id_mensagem, momento = cab["de"], cab["para"], cab["id"], cab["momento"]
        nonce, cifrado = unb64(envelope["nonce"]), unb64(envelope["cifrado"])
        assinatura = unb64(envelope["assinatura"])
        efemera_pub = X25519PublicKey.from_public_bytes(unb64(cab["efemera_pub"]))
        sal = unb64(cab["sal"])
    except (KeyError, TypeError, ValueError, binascii.Error):
        raise Recusa("envelope malformado") from None

    if para != eu:                                                          # 1. destinatário
        raise Recusa("destinatário não confere")
    try:                                                                    # 3. assinatura Ed25519
        ed_pub_remetente.verify(assinatura, dados_assinados(cab, nonce, cifrado))
    except InvalidSignature:
        raise Recusa("assinatura inválida") from None
    if not isinstance(momento, int) or not (agora - JANELA_PASSADO <= momento <= agora + JANELA_FUTURO):
        raise Recusa("mensagem fora da janela de tempo")                    # 4. carimbo de tempo
    if id_mensagem in ids_recebidos:                                        # 5. repetição
        raise Recusa("mensagem repetida")
    chave = derivar_chave(x_priv.exchange(efemera_pub), sal, de, eu)
    try:                                                                    # 6. AES-GCM com o cabeçalho como AAD
        texto = AESGCM(chave).decrypt(nonce, cifrado, canonico(cab))
    except InvalidTag:
        raise Recusa("conteúdo adulterado") from None
    finally:
        del chave
    return texto.decode("utf-8")
