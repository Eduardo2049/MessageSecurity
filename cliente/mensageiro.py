"""Linha de comando do mensageiro.

Uso: python mensageiro.py <usuario> <comando> [argumentos]

  diagnostico [--cert C --chave K | --sem-certificado]   testa HTTPS/mTLS com o proxy
"""
import argparse
import sys

import requests
from cryptography.hazmat.primitives.serialization import load_pem_private_key

import rede


def cmd_diagnostico(args) -> int:
    """Mostra a versão do TLS, o status HTTP e a identidade que o servidor recebeu do proxy."""
    cert = chave = None
    if args.cert:
        with open(args.cert, "rb") as f:
            cert = f.read()
        with open(args.chave, "rb") as f:
            chave = load_pem_private_key(f.read(), password=None)
    elif not args.sem_certificado:
        print("informe --cert e --chave (PEM de teste) ou use --sem-certificado")
        return 2

    try:
        print(f"TLS negociado: {rede.versao_tls(cert, chave)}")
        resposta = rede.sessao(cert, chave).get(f"{rede.URL}/eu", timeout=5)
    except (requests.RequestException, OSError) as erro:
        print(f"conexão recusada: {erro}")
        return 1
    print(f"HTTP {resposta.status_code}")
    print(resposta.text.strip()[:300])
    return 0 if resposta.ok else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="mensageiro.py", description="Mensageiro seguro")
    parser.add_argument("usuario", help="alice, bruno, eva...")
    sub = parser.add_subparsers(dest="comando", required=True)

    p = sub.add_parser("diagnostico", help="testa HTTPS/mTLS com o proxy")
    p.add_argument("--cert", help="certificado PEM de teste")
    p.add_argument("--chave", help="chave PEM de teste (sem senha)")
    p.add_argument("--sem-certificado", action="store_true", help="conecta sem certificado de cliente")
    p.set_defaults(func=cmd_diagnostico)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
