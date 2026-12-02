#!/usr/bin/env bash
# Recria TODA a PKI do zero: raiz, intermediária, certificado do servidor e LCR.
# Apaga o que existia em /ac, /publico e /proxy_tls.
source "$(dirname "$0")/comum.sh"
precisa SENHA_RAIZ SENHA_INTERMEDIARIA SENHA_SERVIDOR

echo ">> apagando AC, arquivos públicos e TLS do proxy"
find /ac "$PUB" "$TLS" -mindepth 1 -delete 2>/dev/null || true
mkdir -p /troca/pedidos /troca/emitidos

bash "$SCRIPTS/criar_raiz.sh"
bash "$SCRIPTS/criar_intermediaria.sh"
bash "$SCRIPTS/emitir_servidor.sh"
bash "$SCRIPTS/gerar_lcr.sh"
echo ">> PKI pronta: raiz, intermediária, certificado do servidor e LCR"
