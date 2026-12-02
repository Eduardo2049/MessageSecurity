#!/usr/bin/env bash
# Revoga certificados e gera a nova LCR.
# Uso: revogar.sh <serial>        ex.: revogar.sh 1002   (serial em hexadecimal)
#      revogar.sh --usuario eva   revoga todos os certificados válidos de "eva"
source "$(dirname "$0")/comum.sh"
precisa SENHA_INTERMEDIARIA

if [ "${1:-}" = "--usuario" ]; then
  NOME="${2:?informe o nome do usuário}"
  # index.txt: status \t validade \t revogação \t serial \t arquivo \t DN
  SERIAIS="$(awk -F'\t' -v dn="/CN=$NOME" '$1 == "V" && $6 == dn {print $4}' "$INTER/index.txt")"
  [ -n "$SERIAIS" ] || { echo "nenhum certificado válido para '$NOME'" >&2; exit 1; }
else
  SERIAIS="${1:?uso: revogar.sh <serial> | revogar.sh --usuario <nome>}"
fi

for S in $SERIAIS; do
  CERT="$INTER/emitidos/$S.pem"
  [ -f "$CERT" ] || { echo "certificado $S não encontrado em $INTER/emitidos" >&2; exit 1; }
  openssl ca -config "$CNF_INTER" -revoke "$CERT" -passin env:SENHA_INTERMEDIARIA 2>/dev/null
  echo "revogado: serial $S ($(openssl x509 -in "$CERT" -noout -subject))"
done

bash "$SCRIPTS/gerar_lcr.sh"
