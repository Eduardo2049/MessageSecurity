#!/usr/bin/env bash
# Cria a AC intermediária (ECDSA P-256, CA:TRUE, pathlen:0), assinada pela raiz.
# Depois disso a chave da raiz não é mais usada pelos scripts do dia a dia.
source "$(dirname "$0")/comum.sh"
precisa SENHA_RAIZ SENHA_INTERMEDIARIA

preparar_dir "$INTER" 1000

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
  -aes-256-cbc -pass env:SENHA_INTERMEDIARIA -out "$INTER/chave.pem"

openssl req -new -key "$INTER/chave.pem" -passin env:SENHA_INTERMEDIARIA \
  -subj "/CN=AC Intermediaria Mensageiro" -out /tmp/intermediaria.csr

openssl ca -config "$CNF_RAIZ" -extensions v3_intermediaria -days 1825 \
  -batch -notext -passin env:SENHA_RAIZ \
  -in /tmp/intermediaria.csr -out "$INTER/cert.pem"

# Último uso da chave da raiz: a LCR da própria raiz (validade de 365 dias).
openssl ca -config "$CNF_RAIZ" -gencrl -passin env:SENHA_RAIZ -out "$PUB/lcr_raiz.pem"

cp "$INTER/cert.pem" "$PUB/intermediaria.pem"
cat "$INTER/cert.pem" "$RAIZ/cert.pem" > "$PUB/cadeia.pem"
rm -f /tmp/intermediaria.csr
echo "AC intermediária criada: $(openssl x509 -in "$INTER/cert.pem" -noout -subject)"
