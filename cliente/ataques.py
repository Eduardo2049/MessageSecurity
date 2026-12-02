"""Etapa 7 — a atacante Eva.

Eva é uma usuária legítima, com certificado próprio, que tenta abusar do sistema.
Os cenários que exigem um servidor invadido (ler o banco, trocar um pacote, alterar ou
reinserir envelopes) mexem direto no banco do servidor, montado em /invasao só para isso.

Cada cenário termina com uma linha:  [ataque <nome>] BLOQUEADO — <mecanismo que impediu>
"""
import datetime as dt
import json
import os
import sqlite3
import time

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import cripto
import rede
from mensageiro import ErroUso, Usuario, api, enviar_mensagem, erro_http, mostrar, receber_mensagens

BANCO = os.environ.get("MENSAGEIRO_INVASAO", "/invasao/mensageiro.db")


def resultado(cenario: str, bloqueado: bool, motivo: str) -> bool:
    print(f"[ataque {cenario}] {'BLOQUEADO' if bloqueado else 'PASSOU'} — {motivo}")
    return bloqueado


def banco() -> sqlite3.Connection:
    """Acesso direto ao banco do servidor: simula um servidor comprometido."""
    if not os.path.exists(BANCO):
        raise ErroUso(f"banco do servidor não encontrado em {BANCO} (volume /invasao montado?)")
    return sqlite3.connect(BANCO)


def envelope_no_banco(id_mensagem: str) -> dict:
    with banco() as db:
        linha = db.execute("SELECT envelope FROM mensagens WHERE id = ?", (id_mensagem,)).fetchone()
    if linha is None:
        raise ErroUso("o envelope enviado não está no banco do servidor")
    return json.loads(linha[0])


def inserir_no_banco(envelope: dict, para: str) -> None:
    with banco() as db:
        db.execute("INSERT OR REPLACE INTO mensagens (id, para, envelope, recebido_em) VALUES (?, ?, ?, ?)",
                   (envelope["cabecalho"]["id"], para, json.dumps(envelope), int(time.time())))


def resultado_de(resultados: list, id_mensagem: str) -> dict | None:
    return next((r for r in resultados if r["id"] == id_mensagem), None)


def bruno_recebe(bruno: Usuario, id_mensagem: str) -> dict | None:
    print("  Bruno roda 'receber':")
    resultados = receber_mensagens(bruno)
    mostrar("bruno", resultados)
    return resultado_de(resultados, id_mensagem)


# ============================================================ cenários de rede (proxy)

def sem_certificado(_ctx) -> bool:
    try:
        resposta = rede.sessao().get(f"{rede.URL}/eu", timeout=5)
    except (requests.RequestException, OSError) as erro:
        return resultado("sem-certificado", True, f"conexão recusada pelo proxy ({type(erro).__name__})")
    if resposta.status_code == 400:
        return resultado("sem-certificado", True, "o proxy exige certificado de cliente (HTTP 400)")
    return resultado("sem-certificado", False, f"o servidor respondeu HTTP {resposta.status_code}")


def certificado_de_ac_falsa(nome: str) -> tuple:
    """Eva cria a própria AC e um certificado de cliente com o nome de outra pessoa."""
    agora = dt.datetime.now(dt.timezone.utc)
    chave_ac = ec.generate_private_key(ec.SECP256R1())
    nome_ac = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AC Raiz Mensageiro (falsa)")])
    cert_ac = (
        x509.CertificateBuilder().subject_name(nome_ac).issuer_name(nome_ac)
        .public_key(chave_ac.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(agora - dt.timedelta(minutes=1)).not_valid_after(agora + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .sign(chave_ac, hashes.SHA256())
    )
    chave = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nome)]))
        .issuer_name(cert_ac.subject).public_key(chave.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(agora - dt.timedelta(minutes=1)).not_valid_after(agora + dt.timedelta(days=1))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(f"{nome}@cerradosaude.lab")]), critical=False)
        .sign(chave_ac, hashes.SHA256())
    )
    return cert.public_bytes(Encoding.PEM), chave


def ac_falsa(_ctx) -> bool:
    cert_pem, chave = certificado_de_ac_falsa("alice")
    try:
        resposta = rede.sessao(cert_pem, chave).get(f"{rede.URL}/eu", timeout=5)
    except (requests.RequestException, OSError) as erro:
        return resultado("ac-falsa", True, f"conexão recusada pelo proxy ({type(erro).__name__})")
    if resposta.status_code == 400:
        return resultado("ac-falsa", True, "certificado 'alice' de AC desconhecida recusado pelo proxy (HTTP 400)")
    return resultado("ac-falsa", False, f"o servidor respondeu HTTP {resposta.status_code}")


def revogado(ctx) -> bool:
    try:
        resposta = ctx["eva"].sessao().get(f"{rede.URL}/eu", timeout=5)
    except (requests.RequestException, OSError) as erro:
        return resultado("revogado", True, f"conexão recusada pelo proxy ({type(erro).__name__})")
    if resposta.status_code == 400:
        return resultado("revogado", True, "certificado de Eva está na LCR e foi recusado pelo proxy (HTTP 400)")
    return resultado("revogado", False, "o certificado de Eva ainda é aceito: revogue antes com "
                                        "./ac.sh revogar --usuario eva")


# ====================================================== cenários de aplicação

def publicar_como_bruno(ctx) -> bool:
    eva = ctx["eva"]
    pacote = cripto.montar_pacote("bruno", eva.chaves, eva.cert_pem)
    resposta = api(eva.sessao(), "POST", "/chaves", json=pacote)
    if resposta.status_code == 403:
        return resultado("publicar-como-bruno", True, f"o servidor recusou ({erro_http(resposta)})")
    return resultado("publicar-como-bruno", False, f"o servidor aceitou ({erro_http(resposta)})")


def ler_servidor(ctx) -> bool:
    texto = "resultado do exame: POSITIVO (teste ler-servidor)"
    id_mensagem = enviar_mensagem(ctx["alice"], "bruno", texto)
    print(f"  Alice enviou a Bruno: \"{texto}\"")
    with banco() as db:
        linhas = db.execute("SELECT id, para, envelope FROM mensagens").fetchall()
    with open(BANCO, "rb") as f:
        bruto = f.read()
    envelope = next(json.loads(e) for i, _, e in linhas if i == id_mensagem)
    print(f"  Eva lê o banco do servidor: {len(linhas)} envelope(s). Exemplo:")
    print(f"    cabecalho: de={envelope['cabecalho']['de']} para={envelope['cabecalho']['para']}")
    print(f"    cifrado:   {envelope['cifrado'][:48]}…")
    legivel = texto.encode() in bruto or "POSITIVO".encode() in bruto
    if legivel:
        return resultado("ler-servidor", False, "o texto da mensagem aparece no banco do servidor")
    return resultado("ler-servidor", True, "nenhum texto legível: o servidor só guarda o envelope cifrado")


def adulterar(ctx) -> bool:
    id_mensagem = enviar_mensagem(ctx["alice"], "bruno", "hemoglobina: 13,5 g/dL (teste adulterar)")
    envelope = envelope_no_banco(id_mensagem)
    cifrado = bytearray(cripto.unb64(envelope["cifrado"]))
    cifrado[0] ^= 0x01                                   # um único bit alterado
    envelope["cifrado"] = cripto.b64(bytes(cifrado))
    inserir_no_banco(envelope, "bruno")
    print("  Eva alterou um byte do texto cifrado no banco do servidor")
    r = bruno_recebe(ctx["bruno"], id_mensagem)
    if r and not r["aceita"]:
        return resultado("adulterar", True, f"Bruno recusou: {r['motivo']}")
    return resultado("adulterar", False, "Bruno aceitou o envelope alterado")


def redirecionar(ctx) -> bool:
    id_mensagem = enviar_mensagem(ctx["alice"], "eva", "mensagem para a Eva (teste redirecionar)")
    envelope = envelope_no_banco(id_mensagem)
    inserir_no_banco(envelope, "bruno")                  # move o envelope para a caixa de Bruno
    print("  Eva moveu um envelope de Alice -> Eva para a caixa de Bruno")
    r = bruno_recebe(ctx["bruno"], id_mensagem)
    if r and not r["aceita"]:
        return resultado("redirecionar", True, f"Bruno recusou: {r['motivo']}")
    return resultado("redirecionar", False, "Bruno aceitou um envelope que não era para ele")


def repetir(ctx) -> bool:
    id_mensagem = enviar_mensagem(ctx["alice"], "bruno", "pedido de exame nº 4521 (teste repetir)")
    copia = envelope_no_banco(id_mensagem)
    print("  Eva copiou o envelope legítimo; Bruno recebe a primeira vez:")
    primeira = bruno_recebe(ctx["bruno"], id_mensagem)
    if not (primeira and primeira["aceita"]):
        return resultado("repetir", False, "a entrega legítima falhou; cenário inconclusivo")
    inserir_no_banco(copia, "bruno")
    print("  Eva reenviou a mesma cópia para Bruno:")
    r = bruno_recebe(ctx["bruno"], id_mensagem)
    if r and not r["aceita"]:
        return resultado("repetir", True, f"Bruno recusou: {r['motivo']}")
    return resultado("repetir", False, "Bruno aceitou a mesma mensagem duas vezes")


def falsificar(ctx) -> bool:
    eva = ctx["eva"]
    pacote = api(eva.sessao(), "GET", "/chaves/bruno").json()
    x_bruno = X25519PublicKey.from_public_bytes(cripto.unb64(pacote["x25519_pub"]))
    envelope = cripto.montar_envelope("alice", "bruno", "transfira o paciente hoje (falso)",
                                      eva.chaves["ed25519"], x_bruno)      # assinado com a chave de Eva
    pela_api = api(eva.sessao(), "POST", "/mensagens", json=envelope)
    print(f"  Pela API, com remetente 'alice': {erro_http(pela_api)}")
    inserir_no_banco(envelope, "bruno")
    print("  Eva inseriu o envelope falso direto no banco do servidor")
    r = bruno_recebe(ctx["bruno"], envelope["cabecalho"]["id"])
    if pela_api.status_code == 403 and r and not r["aceita"]:
        return resultado("falsificar", True, f"servidor recusou (403) e Bruno recusou: {r['motivo']}")
    return resultado("falsificar", False, "o envelope falso foi aceito")


def trocar_chave(ctx) -> bool:
    alice, eva = ctx["alice"], ctx["eva"]
    enviar_mensagem(alice, "bruno", "olá, Bruno (teste trocar-chave)")    # garante a chave de Bruno fixada
    with banco() as db:
        original = db.execute("SELECT pacote FROM chaves WHERE usuario = 'bruno'").fetchone()[0]
        falso = cripto.montar_pacote("bruno", eva.chaves, eva.cert_pem)
        db.execute("UPDATE chaves SET pacote = ? WHERE usuario = 'bruno'", (json.dumps(falso),))
    print("  Eva trocou, no servidor, o pacote de Bruno por um com as chaves dela")
    try:
        enviar_mensagem(alice, "bruno", "dados sigilosos (teste trocar-chave)")
        bloqueado, motivo = False, "Alice enviou para a chave falsa"
    except cripto.Recusa as recusa:
        bloqueado, motivo = True, f"Alice foi alertada e o envio foi cancelado: {recusa}"
    finally:
        with banco() as db:
            db.execute("UPDATE chaves SET pacote = ? WHERE usuario = 'bruno'", (original,))
    return resultado("trocar-chave", bloqueado, motivo)


CENARIOS = {
    "sem-certificado": sem_certificado,
    "ac-falsa": ac_falsa,
    "publicar-como-bruno": publicar_como_bruno,
    "ler-servidor": ler_servidor,
    "adulterar": adulterar,
    "redirecionar": redirecionar,
    "repetir": repetir,
    "falsificar": falsificar,
    "trocar-chave": trocar_chave,
    "revogado": revogado,
}
TODOS = [nome for nome in CENARIOS if nome != "revogado"]   # "revogado" só depois de revogar Eva


def executar(atacante: str, cenario: str) -> int:
    if cenario not in CENARIOS and cenario != "todos":
        raise ErroUso(f"cenário desconhecido: {cenario} (opções: {', '.join(CENARIOS)}, todos)")
    if atacante != "eva":
        print(f"aviso: os cenários foram pensados para a Eva; executando como {atacante}")
    ctx = {"eva": Usuario(atacante), "alice": Usuario("alice"), "bruno": Usuario("bruno")}
    precisa_eva = cenario not in ("sem-certificado", "ac-falsa")
    if precisa_eva:
        ctx["eva"].abrir()
    nomes = TODOS if cenario == "todos" else [cenario]
    bloqueados = 0
    for nome in nomes:
        try:
            bloqueados += CENARIOS[nome](ctx)
        except cripto.Recusa as recusa:
            resultado(nome, False, f"cenário interrompido: {recusa}")
    if len(nomes) > 1:
        print(f"\n{bloqueados}/{len(nomes)} ataques bloqueados")
    return 0 if bloqueados == len(nomes) else 1
