#!/usr/bin/env bash
# Gera a LCR da intermediária e junta com a da raiz em /publico/lcr.pem (usado pelo nginx).
# O nginx exige LCR de TODOS os níveis da cadeia; só a da intermediária recusa todo mundo.
source "$(dirname "$0")/comum.sh"
precisa SENHA_INTERMEDIARIA

openssl ca -config "$CNF_INTER" -gencrl -passin env:SENHA_INTERMEDIARIA \
  -out "$PUB/lcr_intermediaria.pem"

cat "$PUB/lcr_raiz.pem" "$PUB/lcr_intermediaria.pem" > "$PUB/lcr.pem.tmp"
mv "$PUB/lcr.pem.tmp" "$PUB/lcr.pem"

N="$(openssl crl -in "$PUB/lcr_intermediaria.pem" -noout -text | grep -c 'Serial Number' || true)"
echo "LCR atualizada: $N certificado(s) revogado(s)"
