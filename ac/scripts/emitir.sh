#!/usr/bin/env bash
# Emite um certificado a partir de um CSR, pela AC intermediária.
# Uso: emitir.sh <servidor|usuario> <arquivo.csr> <saida.pem> [email]
#   usuario: 365 dias, clientAuth, e-mail no SAN (padrão: <cn>@cerradosaude.lab)
#   servidor: 90 dias, serverAuth, DNS:mensageiro.lab
source "$(dirname "$0")/comum.sh"
precisa SENHA_INTERMEDIARIA

TIPO="${1:?uso: emitir.sh <servidor|usuario> <csr> <saida> [email]}"
CSR="${2:?informe o arquivo .csr}"
SAIDA="${3:?informe o arquivo de saída .pem}"
EMAIL_USUARIO="${4:-}"

[ -f "$CSR" ] || { echo "RECUSADO: CSR não encontrado: $CSR" >&2; exit 1; }

# 1. Prova de posse: a assinatura do CSR precisa conferir.
#    Atenção: no OpenSSL 3.0 o "req -verify" devolve código 0 mesmo quando falha,
#    por isso conferimos o texto "verify OK".
if ! openssl req -in "$CSR" -noout -verify 2>&1 | grep -q "verify OK"; then
  echo "RECUSADO: assinatura do CSR não confere (prova de posse)" >&2
  exit 2
fi

# 2. O CSR não pode pedir para ser AC.
if openssl req -in "$CSR" -noout -text | grep -q "CA:TRUE"; then
  echo "RECUSADO: o CSR pede CA:TRUE" >&2
  exit 3
fi

CN="$(openssl req -in "$CSR" -noout -subject -nameopt multiline | awk -F' = ' '/commonName/ {print $2}')"

case "$TIPO" in
  servidor)
    [ "$CN" = "mensageiro.lab" ] || { echo "RECUSADO: CN do servidor deve ser mensageiro.lab" >&2; exit 4; }
    EXT=v3_servidor; DIAS=90 ;;
  usuario)
    [[ "$CN" =~ ^[a-z0-9_-]+$ ]] || { echo "RECUSADO: CN de usuário inválido: '$CN'" >&2; exit 4; }
    EXT=v3_usuario; DIAS=365
    [ -n "$EMAIL_USUARIO" ] || EMAIL_USUARIO="$CN@cerradosaude.lab" ;;
  *)
    echo "tipo inválido: $TIPO (use servidor ou usuario)" >&2; exit 1 ;;
esac
export EMAIL_USUARIO

mkdir -p "$(dirname "$SAIDA")"
openssl ca -config "$CNF_INTER" -extensions "$EXT" -days "$DIAS" \
  -batch -notext -passin env:SENHA_INTERMEDIARIA \
  -in "$CSR" -out "$SAIDA" 2>/tmp/emitir.err || { cat /tmp/emitir.err >&2; exit 5; }

echo "emitido: $CN | serial $(openssl x509 -in "$SAIDA" -noout -serial | cut -d= -f2) | $SAIDA"
