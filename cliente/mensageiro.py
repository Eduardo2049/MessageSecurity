"""Linha de comando do mensageiro.

Uso: python mensageiro.py <usuario> <comando> [argumentos]

  registrar [--forcar]                gera as chaves, o arquivo cifrado e o CSR      (Etapa 4)
  publicar                            guarda o certificado e publica o pacote        (Etapa 4)
  diretorio                           lista quem publicou chaves no servidor         (Etapa 4)
  diagnostico [--sem-certificado]     testa HTTPS/mTLS com o proxy                   (Etapa 3)
  enviar <destinatario> <texto>       envia mensagem cifrada de ponta a ponta        (Etapa 5)
  receber                             baixa, verifica e decifra as mensagens         (Etapa 6)
  atacar <cenario|todos>              cenários da atacante Eva                       (Etapa 7)

Senha do usuário: pedida no terminal, ou lida de SENHA_<USUARIO> (ex.: SENHA_ALICE).
"""
import argparse
import datetime as dt
import getpass
import json
import logging
import os
import sys
import tempfile
from urllib.parse import quote

import requests
from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_private_key

import cripto
import rede

DADOS = os.environ.get("MENSAGEIRO_DADOS", "/dados")
TROCA = os.environ.get("MENSAGEIRO_TROCA", "/troca")
PUBLICO = os.environ.get("MENSAGEIRO_PUBLICO", "/publico")
ESTADO_LOCAL = ("fixadas.json", "ids_recebidos.json")     # chaves fixadas e ids já recebidos


class ErroUso(Exception):
    """Erro com mensagem curta para o usuário (sem stack trace)."""


# ================================================================== usuário local

def senha_de(usuario: str, confirmar: bool = False) -> str:
    senha = os.environ.get(f"SENHA_{usuario.upper()}")
    if senha:
        return senha
    try:
        senha = getpass.getpass(f"senha de {usuario}: ")
        if confirmar and getpass.getpass("repita a senha: ") != senha:
            raise ErroUso("as senhas não conferem")
    except EOFError:
        raise ErroUso(f"sem terminal para pedir a senha: defina SENHA_{usuario.upper()}") from None
    if not senha:
        raise ErroUso("a senha não pode ser vazia")
    return senha


class Usuario:
    """Dados locais de um usuário: arquivo cifrado de chaves, chaves fixadas, ids recebidos e log."""

    def __init__(self, nome: str, senha: str | None = None):
        self.nome = nome
        self.pasta = os.path.join(DADOS, nome)
        self.arquivo = os.path.join(self.pasta, "chaves.json")
        self._senha = senha
        self.segredos = None
        self.chaves = None
        self._sessao = None

    @property
    def senha(self) -> str:
        if self._senha is None:
            self._senha = senha_de(self.nome)
        return self._senha

    def abrir(self) -> "Usuario":
        try:
            self.segredos = cripto.abrir(self.nome, self.senha, self.arquivo)
        except cripto.ErroChaves as erro:
            raise ErroUso(str(erro)) from None
        self.chaves = cripto.importar_chaves(self.segredos)
        return self

    def salvar(self) -> None:
        """Grava o arquivo cifrado (novo sal e novo nonce a cada gravação)."""
        os.makedirs(self.pasta, exist_ok=True)
        self._gravar_json(self.arquivo, cripto.proteger(self.nome, self.senha, self.segredos))

    @property
    def cert_pem(self) -> bytes:
        if not self.segredos or not self.segredos.get("certificado"):
            raise ErroUso(f"{self.nome} ainda não tem certificado: rode 'publicar' depois da emissão")
        return self.segredos["certificado"].encode("ascii")

    def sessao(self) -> requests.Session:
        if self._sessao is None:
            if self.chaves is None:
                self.abrir()
            self._sessao = rede.sessao(self.cert_pem, self.chaves["p256"])
        return self._sessao

    def ler_json(self, nome: str, padrao):
        try:
            with open(os.path.join(self.pasta, nome), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return padrao

    def salvar_json(self, nome: str, dados) -> None:
        os.makedirs(self.pasta, exist_ok=True)
        self._gravar_json(os.path.join(self.pasta, nome), dados)

    @staticmethod
    def _gravar_json(caminho: str, dados) -> None:
        pasta = os.path.dirname(caminho)
        with tempfile.NamedTemporaryFile("w", dir=pasta, delete=False, encoding="utf-8") as f:
            json.dump(dados, f, indent=2, ensure_ascii=False)
        os.replace(f.name, caminho)

    def registro(self) -> logging.Logger:
        """Log técnico em /dados/<usuario>/mensageiro.log (as mensagens na tela ficam curtas)."""
        log = logging.getLogger(f"mensageiro.{self.nome}")
        if not log.handlers:
            os.makedirs(self.pasta, exist_ok=True)
            arquivo = logging.FileHandler(os.path.join(self.pasta, "mensageiro.log"), encoding="utf-8")
            arquivo.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
            log.addHandler(arquivo)
            log.setLevel(logging.INFO)
            log.propagate = False
        return log


# ======================================================================== servidor

def api(sessao: requests.Session, metodo: str, caminho: str, **kwargs) -> requests.Response:
    try:
        return sessao.request(metodo, f"{rede.URL}{caminho}", timeout=15, **kwargs)
    except (requests.RequestException, OSError) as erro:
        raise ErroUso(f"falha ao falar com o servidor: {erro}") from None


def erro_http(resposta: requests.Response) -> str:
    try:
        return f"HTTP {resposta.status_code}: {resposta.json()['erro']}"
    except (ValueError, KeyError, TypeError):
        return f"HTTP {resposta.status_code}"


def material_publico() -> tuple:
    """Raiz, intermediária e LCRs publicadas pela AC (volume /publico, somente leitura)."""
    def ler(nome):
        with open(os.path.join(PUBLICO, nome), "rb") as f:
            return f.read()
    try:
        return (
            x509.load_pem_x509_certificate(ler("raiz.pem")),
            x509.load_pem_x509_certificate(ler("intermediaria.pem")),
            x509.load_pem_x509_crl(ler("lcr_raiz.pem")),
            x509.load_pem_x509_crl(ler("lcr_intermediaria.pem")),
        )
    except (OSError, ValueError) as erro:
        raise ErroUso(f"material público da AC indisponível em {PUBLICO}: {erro}") from None


def obter_pacote(usuario: Usuario, outro: str, aceitar: bool = False, interativo: bool = False) -> tuple:
    """Baixa e valida o pacote de chaves de outro usuário, sem confiar no servidor.

    A chave fixada é conferida ANTES das demais validações, para o alerta aparecer sempre que mudar.
    """
    resposta = api(usuario.sessao(), "GET", f"/chaves/{quote(outro, safe='')}")
    if resposta.status_code == 404:
        raise cripto.Recusa(f"{outro} não publicou chaves")
    if resposta.status_code != 200:
        raise ErroUso(f"não foi possível obter as chaves de {outro} ({erro_http(resposta)})")
    pacote = resposta.json()

    impressao = cripto.impressao_do_pacote(pacote)
    fixadas = usuario.ler_json("fixadas.json", {})
    anterior = fixadas.get(outro)
    if anterior and anterior != impressao:
        print(f"ATENÇÃO: as chaves de {outro} mudaram desde o último contato!")
        print(f"  fixada: {anterior[:32]}…")
        print(f"  agora:  {impressao[:32]}…")
        confirmado = aceitar or (interativo and sys.stdin.isatty()
                                 and input("Confirmar a nova chave? [s/N] ").strip().lower() == "s")
        if not confirmado:
            raise cripto.Recusa(f"chave de {outro} alterada")

    chaves = cripto.validar_pacote(pacote, outro, *material_publico())
    if anterior != impressao:
        fixadas[outro] = impressao
        usuario.salvar_json("fixadas.json", fixadas)
    return chaves


# ======================================================================= comandos

def cmd_registrar(args) -> int:
    usuario = Usuario(args.usuario)
    if os.path.exists(usuario.arquivo) and not args.forcar:
        raise ErroUso(f"{args.usuario} já está registrado (use --forcar para gerar chaves novas)")
    usuario._senha = senha_de(args.usuario, confirmar=True)
    chaves = cripto.gerar_chaves()
    usuario.segredos = {**cripto.exportar_chaves(chaves), "certificado": None}
    usuario.salvar()
    for nome in ESTADO_LOCAL:            # chaves novas: descarta o estado local anterior
        caminho = os.path.join(usuario.pasta, nome)
        if os.path.exists(caminho):
            os.remove(caminho)
    pedido = os.path.join(TROCA, "pedidos", f"{args.usuario}.csr")
    os.makedirs(os.path.dirname(pedido), exist_ok=True)
    with open(pedido, "wb") as f:
        f.write(cripto.gerar_csr(args.usuario, chaves["p256"]))
    print(f"chaves de {args.usuario} geradas e cifradas em {usuario.arquivo}")
    print(f"CSR gravado em {pedido}; no hospedeiro, emita o certificado:")
    print(f"  ./ac.sh emitir usuario {pedido} {TROCA}/emitidos/{args.usuario}.pem")
    return 0


def cmd_publicar(args) -> int:
    usuario = Usuario(args.usuario).abrir()
    caminho = args.cert or os.path.join(TROCA, "emitidos", f"{args.usuario}.pem")
    try:
        with open(caminho, "rb") as f:
            cert_pem = f.read()
    except OSError:
        raise ErroUso(f"certificado não encontrado em {caminho}: emita com ./ac.sh emitir") from None
    if not cripto.certificado_confere(cert_pem, usuario.chaves["p256"]):
        raise ErroUso("o certificado não corresponde à chave deste usuário (registre e emita de novo)")
    usuario.segredos["certificado"] = cert_pem.decode("ascii")
    usuario.salvar()
    pacote = cripto.montar_pacote(args.usuario, usuario.chaves, cert_pem)
    resposta = api(usuario.sessao(), "POST", "/chaves", json=pacote)
    if resposta.status_code != 201:
        raise ErroUso(f"o servidor recusou a publicação ({erro_http(resposta)})")
    print(f"pacote de chaves de {args.usuario} publicado")
    return 0


def cmd_diretorio(args) -> int:
    resposta = api(Usuario(args.usuario).sessao(), "GET", "/chaves")
    if resposta.status_code != 200:
        raise ErroUso(erro_http(resposta))
    print("usuários com chaves publicadas: " + ", ".join(resposta.json()["usuarios"]))
    return 0


def cmd_diagnostico(args) -> int:
    """Versão do TLS, status HTTP e identidade que o servidor recebeu do proxy."""
    cert = chave = None
    if args.cert:
        with open(args.cert, "rb") as f:
            cert = f.read()
        with open(args.chave, "rb") as f:
            chave = load_pem_private_key(f.read(), password=None)
    elif not args.sem_certificado:
        usuario = Usuario(args.usuario).abrir()
        cert, chave = usuario.cert_pem, usuario.chaves["p256"]
    try:
        print(f"TLS negociado: {rede.versao_tls(cert, chave)}")
        resposta = rede.sessao(cert, chave).get(f"{rede.URL}/eu", timeout=5)
    except (requests.RequestException, OSError) as erro:
        print(f"conexão recusada: {erro}")
        return 1
    print(f"HTTP {resposta.status_code}")
    print(resposta.text.strip()[:300])
    return 0 if resposta.ok else 1


def enviar_mensagem(usuario: Usuario, destinatario: str, texto: str,
                    aceitar: bool = False, interativo: bool = False) -> str:
    """Passos 1 a 9 do envio. Devolve o id da mensagem."""
    if usuario.chaves is None:
        usuario.abrir()
    _, x_pub = obter_pacote(usuario, destinatario, aceitar, interativo)        # 1 e 2
    envelope = cripto.montar_envelope(usuario.nome, destinatario, texto,      # 3 a 8
                                      usuario.chaves["ed25519"], x_pub)
    resposta = api(usuario.sessao(), "POST", "/mensagens", json=envelope)       # 9
    if resposta.status_code != 201:
        raise ErroUso(f"o servidor recusou o envio ({erro_http(resposta)})")
    return envelope["cabecalho"]["id"]


def cmd_enviar(args) -> int:
    usuario = Usuario(args.usuario).abrir()
    try:
        id_mensagem = enviar_mensagem(usuario, args.destinatario, args.texto,
                                      aceitar=args.aceitar_nova_chave, interativo=True)
    except cripto.Recusa as motivo:
        print(f"envio cancelado: {motivo}")
        return 1
    print(f"mensagem cifrada enviada a {args.destinatario} (id {id_mensagem})")
    return 0


def receber_mensagens(usuario: Usuario) -> list:
    """Baixa os envelopes e aplica as 6 verificações. Devolve uma lista de resultados."""
    if usuario.chaves is None:
        usuario.abrir()
    log = usuario.registro()
    resposta = api(usuario.sessao(), "GET", "/mensagens")
    if resposta.status_code != 200:
        raise ErroUso(f"não foi possível baixar as mensagens ({erro_http(resposta)})")
    ids = set(usuario.ler_json("ids_recebidos.json", []))
    resultados = []
    for envelope in resposta.json()["envelopes"]:
        cab = envelope.get("cabecalho") if isinstance(envelope, dict) else None
        de = cab.get("de", "?") if isinstance(cab, dict) else "?"
        id_mensagem = cab.get("id") if isinstance(cab, dict) else None
        processado = False
        try:
            if not isinstance(cab, dict) or not isinstance(de, str):
                raise cripto.Recusa("envelope malformado")
            if cab.get("para") != usuario.nome:                                # 1. destinatário
                raise cripto.Recusa("destinatário não confere")
            ed_pub, _ = obter_pacote(usuario, de)                               # 2. pacote do remetente
            texto = cripto.abrir_envelope(envelope, usuario.nome, usuario.chaves["x25519"],
                                          ed_pub, ids)                          # 3 a 6
            ids.add(id_mensagem)
            usuario.salvar_json("ids_recebidos.json", sorted(ids))
            momento = dt.datetime.fromtimestamp(cab["momento"], dt.timezone.utc).strftime("%d/%m %H:%M UTC")
            resultados.append({"id": id_mensagem, "de": de, "aceita": True, "texto": texto, "momento": momento})
            log.info("aceita: de=%s id=%s", de, id_mensagem)
            processado = True
        except cripto.Recusa as motivo:
            resultados.append({"id": id_mensagem, "de": de, "aceita": False, "motivo": str(motivo)})
            log.warning("recusada: de=%s id=%s motivo=%s envelope=%s",
                        de, id_mensagem, motivo, json.dumps(envelope)[:4000])
            processado = True
        finally:
            # aceita ou descartada: confirma ao servidor, que remove o envelope da caixa
            if processado and isinstance(id_mensagem, str):
                api(usuario.sessao(), "DELETE", f"/mensagens/{quote(id_mensagem, safe='')}")
    return resultados


def mostrar(usuario: str, resultados: list) -> None:
    if not resultados:
        print(f"nenhuma mensagem nova para {usuario}")
    for r in resultados:
        if r["aceita"]:
            print(f"[{r['de']} → {usuario}, {r['momento']}] {r['texto']}")
        else:
            print(f"RECUSADA (de {r['de']}): {r['motivo']}")


def cmd_receber(args) -> int:
    usuario = Usuario(args.usuario)
    mostrar(args.usuario, receber_mensagens(usuario))
    return 0


def cmd_atacar(args) -> int:
    import ataques  # só carrega o módulo de ataques quando ele é usado
    return ataques.executar(args.usuario, args.cenario)


# ===================================================================== argumentos

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="mensageiro.py", description="Mensageiro seguro")
    parser.add_argument("usuario", help="alice, bruno, eva...")
    sub = parser.add_subparsers(dest="comando", required=True)

    p = sub.add_parser("registrar", help="gera chaves, arquivo cifrado e CSR")
    p.add_argument("--forcar", action="store_true", help="substitui as chaves existentes")
    p.set_defaults(func=cmd_registrar)

    p = sub.add_parser("publicar", help="guarda o certificado emitido e publica o pacote de chaves")
    p.add_argument("--cert", help="caminho do certificado (padrão: /troca/emitidos/<usuario>.pem)")
    p.set_defaults(func=cmd_publicar)

    sub.add_parser("diretorio", help="lista quem publicou chaves").set_defaults(func=cmd_diretorio)

    p = sub.add_parser("diagnostico", help="testa HTTPS/mTLS com o proxy")
    p.add_argument("--cert", help="certificado PEM de teste (em vez do arquivo de chaves)")
    p.add_argument("--chave", help="chave PEM de teste, sem senha")
    p.add_argument("--sem-certificado", action="store_true", help="conecta sem certificado de cliente")
    p.set_defaults(func=cmd_diagnostico)

    p = sub.add_parser("enviar", help="envia mensagem cifrada de ponta a ponta")
    p.add_argument("destinatario")
    p.add_argument("texto")
    p.add_argument("--aceitar-nova-chave", action="store_true", help="confirma chave alterada do destinatário")
    p.set_defaults(func=cmd_enviar)

    sub.add_parser("receber", help="baixa, verifica e decifra as mensagens").set_defaults(func=cmd_receber)

    p = sub.add_parser("atacar", help="cenários da atacante Eva")
    p.add_argument("cenario", help="sem-certificado, ac-falsa, publicar-como-bruno, ler-servidor, adulterar, "
                                   "redirecionar, repetir, falsificar, trocar-chave, revogado ou todos")
    p.set_defaults(func=cmd_atacar)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ErroUso as erro:
        print(f"erro: {erro}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
