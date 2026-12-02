#!/usr/bin/env bash
# Gera a chave do servidor (P-256, cifrada) e o certificado mensageiro.lab para o proxy.
source "$(dirname "$0")/comum.sh"
precisa SENHA_INTERMEDIARIA SENHA_SERVIDOR

mkdir -p "$TLS"

# A senha vai primeiro: o proxy só inicia quando servidor_cadeia.pem existir.
printf '%s\n' "$SENHA_SERVIDOR" > "$TLS/senha"

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
  -aes-256-cbc -pass env:SENHA_SERVIDOR -out "$TLS/servidor.key"

openssl req -new -key "$TLS/servidor.key" -passin env:SENHA_SERVIDOR \
  -subj "/CN=mensageiro.lab" -out /tmp/servidor.csr

bash "$SCRIPTS/emitir.sh" servidor /tmp/servidor.csr /tmp/servidor.pem

# nginx: certificado do servidor seguido da intermediária
cat /tmp/servidor.pem "$INTER/cert.pem" > "$TLS/servidor_cadeia.pem"
chmod 600 "$TLS/servidor.key" "$TLS/senha"
rm -f /tmp/servidor.csr /tmp/servidor.pem
