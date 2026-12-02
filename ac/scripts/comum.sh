#!/usr/bin/env bash
# Definições compartilhadas por todos os scripts da AC. Não execute direto: use "source".
set -euo pipefail

CNF_RAIZ=/opt/ac/openssl/raiz.cnf
CNF_INTER=/opt/ac/openssl/intermediaria.cnf
RAIZ=/ac/raiz
INTER=/ac/intermediaria
PUB=/publico
TLS=/proxy_tls
SCRIPTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# O intermediaria.cnf usa $ENV::EMAIL_USUARIO. O OpenSSL lê essa variável em TODO comando
# que usa o arquivo (inclusive -revoke e -gencrl) e falha se ela não existir.
export EMAIL_USUARIO="${EMAIL_USUARIO:-}"

# precisa VAR1 VAR2 ... -> aborta se alguma variável estiver vazia
precisa() {
  for v in "$@"; do
    if [ -z "${!v:-}" ]; then
      echo "erro: a variável $v não foi definida (use ./ac.sh no hospedeiro)" >&2
      exit 1
    fi
  done
}

# preparar_dir <dir> <serial inicial> -> estrutura de banco do "openssl ca"
preparar_dir() {
  mkdir -p "$1/emitidos"
  : > "$1/index.txt"
  echo "$2" > "$1/serial"
  echo 1000 > "$1/crlnumber"
}
