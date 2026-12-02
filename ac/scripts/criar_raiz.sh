#!/usr/bin/env bash
# Cria a AC raiz: chave ECDSA P-384 cifrada + certificado autoassinado de 10 anos.
source "$(dirname "$0")/comum.sh"
precisa SENHA_RAIZ

if [ -f "$RAIZ/chave.pem" ]; then
  echo "a AC raiz já existe; para começar do zero use recriar.sh" >&2
  exit 1
fi

preparar_dir "$RAIZ" 01

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 \
  -aes-256-cbc -pass env:SENHA_RAIZ -out "$RAIZ/chave.pem"

openssl req -config "$CNF_RAIZ" -new -x509 -days 3650 -sha384 \
  -key "$RAIZ/chave.pem" -passin env:SENHA_RAIZ \
  -extensions v3_raiz -out "$RAIZ/cert.pem"

cp "$RAIZ/cert.pem" "$PUB/raiz.pem"
echo "AC raiz criada: $(openssl x509 -in "$RAIZ/cert.pem" -noout -subject)"
