#!/usr/bin/env bash
# Roda um script da AC dentro do contêiner "ac", passando as senhas do .env só nesta execução.
#
# Uso: ./ac.sh <script> [argumentos]
#   ./ac.sh recriar                                                    PKI do zero
#   ./ac.sh emitir usuario /troca/pedidos/alice.csr /troca/emitidos/alice.pem
#   ./ac.sh revogar 1002          |   ./ac.sh revogar --usuario eva
#   ./ac.sh gerar_lcr
# Depois de recriar, revogar ou gerar_lcr, o proxy é recarregado automaticamente.
set -euo pipefail
cd "$(dirname "$0")"

# Git Bash (Windows): impede que caminhos como /opt/ac virem C:/Program Files/Git/opt/ac
export MSYS_NO_PATHCONV=1

if [ -f .env ]; then
  # tr remove o \r caso o .env tenha sido salvo com quebra de linha do Windows (CRLF)
  set -a; . <(tr -d '\r' < .env); set +a
fi
: "${SENHA_RAIZ:?defina SENHA_RAIZ no .env (cp .env.example .env)}"
: "${SENHA_INTERMEDIARIA:?defina SENHA_INTERMEDIARIA no .env}"
: "${SENHA_SERVIDOR:?defina SENHA_SERVIDOR no .env}"

SCRIPT="${1:?uso: ./ac.sh <recriar|emitir|revogar|gerar_lcr|...> [argumentos]}"
shift

docker compose exec -T \
  -e SENHA_RAIZ="$SENHA_RAIZ" \
  -e SENHA_INTERMEDIARIA="$SENHA_INTERMEDIARIA" \
  -e SENHA_SERVIDOR="$SENHA_SERVIDOR" \
  ac bash "/opt/ac/scripts/$SCRIPT.sh" "$@"

case "$SCRIPT" in
  recriar|revogar|gerar_lcr)
    # Se o nginx ainda está esperando os certificados, ele inicia sozinho; senão, recarrega.
    if docker compose exec -T proxy nginx -s reload >/dev/null 2>&1; then
      echo ">> proxy recarregado"
    fi ;;
esac
