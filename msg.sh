#!/usr/bin/env bash
# Atalho para o cliente: roda o mensageiro.py dentro do contêiner "cliente".
#
# Uso: ./msg.sh <usuario> <comando> [argumentos]
#   ./msg.sh alice registrar
#   ./msg.sh alice publicar
#   ./msg.sh alice enviar bruno "texto da mensagem"
#   ./msg.sh bruno receber
#
# As senhas dos usuários de teste vêm do .env (SENHA_ALICE, SENHA_BRUNO, SENHA_EVA).
# Sem elas, use direto: docker compose exec cliente python mensageiro.py <usuario> <comando>
set -euo pipefail
cd "$(dirname "$0")"

# Git Bash (Windows): impede que caminhos como /troca virem C:/Program Files/Git/troca
export MSYS_NO_PATHCONV=1

if [ -f .env ]; then
  # tr remove o \r caso o .env tenha sido salvo com quebra de linha do Windows (CRLF)
  set -a; . <(tr -d '\r' < .env); set +a
fi

SENHAS=()
for u in ALICE BRUNO EVA; do
  v="SENHA_$u"
  if [ -n "${!v:-}" ]; then SENHAS+=(-e "$v=${!v}"); fi
done

exec docker compose exec -T "${SENHAS[@]}" cliente python mensageiro.py "$@"
