"""Testes unitários do cripto.py (sem rede e sem Docker).

Rode dentro do cliente:  docker compose exec -T cliente python -m pytest -q tests
A PKI usada aqui é montada em memória, com a mesma estrutura da AC do projeto.
"""
import datetime as dt
import json
import os
import sys
import time

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cripto  # noqa: E402

AGORA = dt.datetime.now(dt.timezone.utc)


# ============================================================ PKI em memória

def _nome(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _ku_ac():
    return x509.KeyUsage(False, False, False, False, False, True, True, False, False)


def _ac(cn, chave, emissor=None, chave_emissor=None, pathlen=None):
    emissor = emissor or _nome(cn)
    chave_emissor = chave_emissor or chave
    return (
        x509.CertificateBuilder().subject_name(_nome(cn)).issuer_name(emissor)
        .public_key(chave.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(AGORA - dt.timedelta(days=1)).not_valid_after(AGORA + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=pathlen), critical=True)
        .add_extension(_ku_ac(), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(chave.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(chave_emissor.public_key()),
                       critical=False)
        .sign(chave_emissor, hashes.SHA256())
    )


def _lcr(emissor, chave_emissor, revogados=()):
    construtor = (x509.CertificateRevocationListBuilder().issuer_name(emissor.subject)
                  .last_update(AGORA - dt.timedelta(minutes=1)).next_update(AGORA + dt.timedelta(days=30)))
    for serial in revogados:
        construtor = construtor.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(AGORA).build())
    return construtor.sign(chave_emissor, hashes.SHA256())


@pytest.fixture(scope="module")
def pki():
    chave_raiz = ec.generate_private_key(ec.SECP384R1())
    raiz = _ac("AC Raiz Teste", chave_raiz)
    chave_inter = ec.generate_private_key(ec.SECP256R1())
    inter = _ac("AC Intermediaria Teste", chave_inter, raiz.subject, chave_raiz, pathlen=0)

    def emitir(cn, chave_publica):
        cert = (
            x509.CertificateBuilder().subject_name(_nome(cn)).issuer_name(inter.subject)
            .public_key(chave_publica).serial_number(x509.random_serial_number())
            .not_valid_before(AGORA - dt.timedelta(days=1)).not_valid_after(AGORA + dt.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(f"{cn}@teste.lab")]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(chave_inter.public_key()),
                           critical=False)
            .sign(chave_inter, hashes.SHA256())
        )
        return cert.public_bytes(Encoding.PEM)

    return {
        "raiz": raiz, "inter": inter, "emitir": emitir,
        "lcr_raiz": _lcr(raiz, chave_raiz),
        "lcr_inter": lambda revogados=(): _lcr(inter, chave_inter, revogados),
    }


@pytest.fixture(scope="module")
def usuarios(pki):
    dados = {}
    for nome in ("alice", "bruno", "eva"):
        chaves = cripto.gerar_chaves()
        cert = pki["emitir"](nome, chaves["p256"].public_key())
        dados[nome] = {"chaves": chaves, "cert": cert, "pacote": cripto.montar_pacote(nome, chaves, cert)}
    return dados


def validar(pki, pacote, esperado, revogados=()):
    return cripto.validar_pacote(pacote, esperado, pki["raiz"], pki["inter"],
                                 pki["lcr_raiz"], pki["lcr_inter"](revogados))


def envelope_de(usuarios, texto="laudo: glicemia 92 mg/dL", de="alice", para="bruno"):
    x_pub = usuarios[para]["chaves"]["x25519"].public_key()
    return cripto.montar_envelope(de, para, texto, usuarios[de]["chaves"]["ed25519"], x_pub)


def abrir(usuarios, envelope, eu="bruno", de="alice", ids=(), agora=None):
    return cripto.abrir_envelope(envelope, eu, usuarios[eu]["chaves"]["x25519"],
                                 usuarios[de]["chaves"]["ed25519"].public_key(), set(ids), agora)


# ================================================================= utilitários

def test_canonico_independe_da_ordem_das_chaves():
    assert cripto.canonico({"b": 1, "a": "x"}) == cripto.canonico({"a": "x", "b": 1})


def test_base64_ida_e_volta():
    dados = os.urandom(32)
    assert cripto.unb64(cripto.b64(dados)) == dados


# =============================================== Etapa 4: arquivo de chaves cifrado

def test_arquivo_de_chaves_ida_e_volta(tmp_path):
    segredos = cripto.exportar_chaves(cripto.gerar_chaves())
    caminho = tmp_path / "chaves.json"
    caminho.write_text(json.dumps(cripto.proteger("alice", "senha-certa", segredos)))
    assert cripto.abrir("alice", "senha-certa", str(caminho)) == segredos


def test_arquivo_de_chaves_nao_tem_trecho_legivel(tmp_path):
    segredos = cripto.exportar_chaves(cripto.gerar_chaves())
    conteudo = json.dumps(cripto.proteger("alice", "senha", segredos))
    assert segredos["ed25519"] not in conteudo and segredos["x25519"] not in conteudo
    assert "PRIVATE KEY" not in conteudo


@pytest.mark.parametrize("usuario,senha,existe", [
    ("alice", "senha-errada", True),     # senha incorreta
    ("bruno", "senha-certa", True),      # AAD diferente (arquivo de outra pessoa)
    ("alice", "senha-certa", False),     # arquivo inexistente
])
def test_falha_ao_abrir_tem_sempre_a_mesma_mensagem(tmp_path, usuario, senha, existe):
    caminho = tmp_path / "chaves.json"
    if existe:
        caminho.write_text(json.dumps(cripto.proteger("alice", "senha-certa", {"x": "y"})))
    with pytest.raises(cripto.ErroChaves) as erro:
        cripto.abrir(usuario, senha, str(caminho))
    assert str(erro.value) == cripto.ERRO_ABRIR_CHAVES


def test_csr_tem_assinatura_valida_e_nome_do_usuario():
    chaves = cripto.gerar_chaves()
    csr = x509.load_pem_x509_csr(cripto.gerar_csr("alice", chaves["p256"]))
    assert csr.is_signature_valid
    assert csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "alice"


# ======================================================= Etapa 5: pacote e envio

def test_pacote_valido_e_aceito(pki, usuarios):
    ed_pub, x_pub = validar(pki, usuarios["bruno"]["pacote"], "bruno")
    assert ed_pub.public_bytes_raw() == usuarios["bruno"]["chaves"]["ed25519"].public_key().public_bytes_raw()


def test_pacote_com_assinatura_alterada_e_recusado(pki, usuarios):
    pacote = dict(usuarios["bruno"]["pacote"], publicado_em="2000-01-01T00:00:00Z")
    with pytest.raises(cripto.Recusa, match="assinatura do pacote"):
        validar(pki, pacote, "bruno")


def test_pacote_com_chaves_de_outro_e_recusado(pki, usuarios):
    # chaves da Eva com o certificado do Bruno: o vínculo não confere
    falso = cripto.montar_pacote("bruno", usuarios["eva"]["chaves"], usuarios["bruno"]["cert"])
    with pytest.raises(cripto.Recusa, match="vínculo"):
        validar(pki, falso, "bruno")


def test_pacote_de_outro_usuario_e_recusado(pki, usuarios):
    falso = cripto.montar_pacote("bruno", usuarios["eva"]["chaves"], usuarios["eva"]["cert"])
    with pytest.raises(cripto.Recusa, match="não é de bruno"):
        validar(pki, falso, "bruno")


def test_certificado_revogado_e_recusado(pki, usuarios):
    serial = x509.load_pem_x509_certificate(usuarios["eva"]["cert"]).serial_number
    with pytest.raises(cripto.Recusa, match="revogado"):
        validar(pki, usuarios["eva"]["pacote"], "eva", revogados=[serial])


def test_certificado_de_outra_ac_e_recusado(pki, usuarios):
    outra = ec.generate_private_key(ec.SECP256R1())
    ac_falsa = _ac("AC Falsa", outra)
    chaves = cripto.gerar_chaves()
    cert = (
        x509.CertificateBuilder().subject_name(_nome("bruno")).issuer_name(ac_falsa.subject)
        .public_key(chaves["p256"].public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(AGORA - dt.timedelta(days=1)).not_valid_after(AGORA + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.RFC822Name("bruno@teste.lab")]), critical=False)
        .sign(outra, hashes.SHA256())
    ).public_bytes(Encoding.PEM)
    with pytest.raises(cripto.Recusa, match="inválido"):
        validar(pki, cripto.montar_pacote("bruno", chaves, cert), "bruno")


def test_mesmo_texto_gera_envelopes_diferentes(usuarios):
    a, b = envelope_de(usuarios, "mesmo texto"), envelope_de(usuarios, "mesmo texto")
    for campo in ("nonce", "cifrado", "assinatura"):
        assert a[campo] != b[campo]
    for campo in ("id", "efemera_pub", "sal"):
        assert a["cabecalho"][campo] != b["cabecalho"][campo]


def test_id_da_mensagem_e_seguro_para_url(usuarios):
    # o id vai na URL de confirmação (DELETE /mensagens/<id>): 16 bytes em hexadecimal
    id_mensagem = envelope_de(usuarios)["cabecalho"]["id"]
    assert len(id_mensagem) == 32 and all(c in "0123456789abcdef" for c in id_mensagem)


def test_envelope_nao_contem_o_texto(usuarios):
    assert "glicemia" not in json.dumps(envelope_de(usuarios))


# ================================================= Etapa 6: recebimento

def test_envelope_ida_e_volta(usuarios):
    assert abrir(usuarios, envelope_de(usuarios, "olá, Bruno")) == "olá, Bruno"


def test_byte_alterado_no_cifrado_e_recusado(usuarios):
    env = envelope_de(usuarios)
    cifrado = bytearray(cripto.unb64(env["cifrado"]))
    cifrado[0] ^= 0x01
    env["cifrado"] = cripto.b64(bytes(cifrado))
    with pytest.raises(cripto.Recusa, match="assinatura inválida"):
        abrir(usuarios, env)


def test_gcm_detecta_byte_alterado_mesmo_sem_a_assinatura(usuarios):
    env = envelope_de(usuarios)
    cab = env["cabecalho"]
    segredo = usuarios["bruno"]["chaves"]["x25519"].exchange(
        cripto.X25519PublicKey.from_public_bytes(cripto.unb64(cab["efemera_pub"])))
    chave = cripto.derivar_chave(segredo, cripto.unb64(cab["sal"]), "alice", "bruno")
    cifrado = bytearray(cripto.unb64(env["cifrado"]))
    cifrado[-1] ^= 0x01
    with pytest.raises(InvalidTag):
        AESGCM(chave).decrypt(cripto.unb64(env["nonce"]), bytes(cifrado), cripto.canonico(cab))


def test_cabecalho_alterado_e_recusado(usuarios):
    env = envelope_de(usuarios)
    env["cabecalho"]["momento"] += 1
    with pytest.raises(cripto.Recusa, match="assinatura inválida"):
        abrir(usuarios, env)


def test_envelope_redirecionado_e_recusado(usuarios):
    env = envelope_de(usuarios, para="eva")
    with pytest.raises(cripto.Recusa, match="destinatário não confere"):
        abrir(usuarios, env, eu="bruno")


def test_remetente_falsificado_e_recusado(usuarios):
    # Eva assina dizendo ser Alice; Bruno confere com a chave pública da Alice
    x_pub = usuarios["bruno"]["chaves"]["x25519"].public_key()
    env = cripto.montar_envelope("alice", "bruno", "falso", usuarios["eva"]["chaves"]["ed25519"], x_pub)
    with pytest.raises(cripto.Recusa, match="assinatura inválida"):
        abrir(usuarios, env)


def test_mensagem_repetida_e_recusada(usuarios):
    env = envelope_de(usuarios)
    with pytest.raises(cripto.Recusa, match="repetida"):
        abrir(usuarios, env, ids=[env["cabecalho"]["id"]])


@pytest.mark.parametrize("deslocamento", [-8 * 24 * 3600, 10 * 60])
def test_mensagem_fora_da_janela_e_recusada(usuarios, deslocamento):
    env = envelope_de(usuarios)
    with pytest.raises(cripto.Recusa, match="janela"):
        abrir(usuarios, env, agora=int(time.time()) - deslocamento)


def test_info_da_hkdf_amarra_remetente_e_destinatario(usuarios):
    env = envelope_de(usuarios)
    cab = env["cabecalho"]
    segredo = usuarios["bruno"]["chaves"]["x25519"].exchange(
        cripto.X25519PublicKey.from_public_bytes(cripto.unb64(cab["efemera_pub"])))
    chave_errada = cripto.derivar_chave(segredo, cripto.unb64(cab["sal"]), "eva", "bruno")
    with pytest.raises(InvalidTag):
        AESGCM(chave_errada).decrypt(cripto.unb64(env["nonce"]), cripto.unb64(env["cifrado"]), cripto.canonico(cab))


def test_eva_nao_decifra_envelope_de_bruno(usuarios):
    env = envelope_de(usuarios)
    # mesmo ignorando o destinatário, a chave X25519 da Eva não abre o envelope
    with pytest.raises(cripto.Recusa, match="conteúdo adulterado"):
        cripto.abrir_envelope(env, "bruno", usuarios["eva"]["chaves"]["x25519"],
                              usuarios["alice"]["chaves"]["ed25519"].public_key(), set())
