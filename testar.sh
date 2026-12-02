#!/usr/bin/env bash
# Etapa 8 — testes automatizados de ponta a ponta.
#
# Pré-requisito: os contêineres em execução (docker compose up -d --build).
# Uso: ./testar.sh
#
# Recria a AC do zero com senhas aleatórias, registra Alice, Bruno e Eva, troca mensagens
# nos dois sentidos, executa todos os cenários de ataque e termina com o total aprovado.
# Não precisa de .env nem de intervenção manual. Detalhes de cada teste: testar.log
set -u
cd "$(dirname "$0")"

# Git Bash (Windows): impede que caminhos como /troca virem C:/Program Files/Git/troca
export MSYS_NO_PATHCONV=1

aleatoria() { head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
SENHA_RAIZ="$(aleatoria)"; SENHA_INTERMEDIARIA="$(aleatoria)"; SENHA_SERVIDOR="$(aleatoria)"
SENHA_ALICE="$(aleatoria)"; SENHA_BRUNO="$(aleatoria)"; SENHA_EVA="$(aleatoria)"

LOG=testar.log
: > "$LOG"
ok=0; total=0

# teste "descrição" comando [argumentos...]  -> OK se o comando sair com 0
teste() {
  local descricao="$1"; shift
  total=$((total + 1))
  printf '\n### %s\n' "$descricao" >>"$LOG"
  if "$@" >>"$LOG" 2>&1; then
    echo "OK      $descricao"; ok=$((ok + 1))
  else
    echo "FALHOU  $descricao"
  fi
}
nao() { ! "$@"; }
# contem "trecho" comando...  -> roda o comando e confere se a saída tem o trecho
contem() {
  local trecho="$1" saida; shift
  saida="$("$@" 2>&1)"
  printf '%s\n' "$saida"
  grep -qF -- "$trecho" <<<"$saida"
}

ac()  { docker compose exec -T -e SENHA_RAIZ="$SENHA_RAIZ" -e SENHA_INTERMEDIARIA="$SENHA_INTERMEDIARIA" \
          -e SENHA_SERVIDOR="$SENHA_SERVIDOR" ac bash "/opt/ac/scripts/$1.sh" "${@:2}"; }
cli() { docker compose exec -T -e SENHA_ALICE="$SENHA_ALICE" -e SENHA_BRUNO="$SENHA_BRUNO" \
          -e SENHA_EVA="$SENHA_EVA" cliente "$@"; }
msg() { cli python mensageiro.py "$@"; }
recarregar_proxy() { docker compose exec -T proxy nginx -s reload >/dev/null 2>&1 || true; sleep 2; }

echo "== Preparação"
# Estado limpo no servidor (o registro com --forcar limpa o estado local de cada usuário)
cli python -c "import os, sqlite3; c = sqlite3.connect(os.environ.get('MENSAGEIRO_INVASAO', '/invasao/mensageiro.db')); c.execute('DELETE FROM chaves'); c.execute('DELETE FROM mensagens'); c.commit()" >>"$LOG" 2>&1
teste "4 serviços em execução" \
  bash -c '[ "$(docker compose ps --status running --services | wc -l)" -eq 4 ]'

echo "== Etapa 2 — PKI"
teste "AC recriada do zero (raiz, intermediária, servidor e LCR)" contem "PKI pronta" ac recriar
recarregar_proxy
for u in alice bruno eva; do
  teste "registrar $u (3 pares de chaves, arquivo cifrado e CSR)" contem "CSR gravado" msg "$u" registrar --forcar
  teste "AC emite o certificado de $u a partir do CSR" contem "emitido: $u" \
    ac emitir usuario "/troca/pedidos/$u.csr" "/troca/emitidos/$u.pem"
done
teste "cadeia confere até a raiz (servidor, alice, bruno, eva)" contem "eva.pem: OK" \
  docker compose exec -T ac openssl verify -CAfile /publico/raiz.pem -untrusted /publico/intermediaria.pem \
  /proxy_tls/servidor_cadeia.pem /troca/emitidos/alice.pem /troca/emitidos/bruno.pem /troca/emitidos/eva.pem
cli sh -c "sed '5s/./X/7' /troca/pedidos/alice.csr > /troca/pedidos/adulterado.csr" >>"$LOG" 2>&1
teste "CSR adulterado é recusado (prova de posse)" contem "RECUSADO" \
  ac emitir usuario /troca/pedidos/adulterado.csr /troca/emitidos/adulterado.pem
cli openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /tmp/mal.key -subj /CN=mal \
  -addext basicConstraints=critical,CA:TRUE -out /troca/pedidos/mal.csr >>"$LOG" 2>&1
teste "CSR pedindo CA:TRUE é recusado" contem "RECUSADO: o CSR pede CA:TRUE" \
  ac emitir usuario /troca/pedidos/mal.csr /troca/emitidos/mal.pem

echo "== Etapa 3 — HTTPS com TLS 1.3 e mTLS"
teste "cliente NÃO alcança o servidor sem passar pelo proxy" nao cli curl -s -m 3 http://servidor:8000/saude
teste "conexão sem certificado de cliente é recusada (HTTP 400)" contem "HTTP 400" \
  msg alice diagnostico --sem-certificado

echo "== Etapa 4 — chaves dos usuários"
for u in alice bruno eva; do
  teste "publicar o pacote de chaves de $u" contem "publicado" msg "$u" publicar
done
teste "Alice conecta com TLS 1.3 e é identificada pelo certificado" contem '"usuario":"alice"' \
  msg alice diagnostico
teste "arquivo de chaves não tem nenhum trecho legível" nao cli grep -q "PRIVATE KEY" /dados/alice/chaves.json
teste "senha incorreta é recusada" contem "senha incorreta" \
  docker compose exec -T -e SENHA_ALICE=senha-errada cliente python mensageiro.py alice diretorio
teste "diretório lista alice, bruno e eva" contem "alice, bruno, eva" msg alice diretorio

echo "== Etapas 5 e 6 — envio e recebimento"
teste "Alice envia mensagem cifrada a Bruno" contem "enviada a bruno" \
  msg alice enviar bruno "Laudo 2231: glicemia 92 mg/dL"
teste "o envelope no servidor não contém o texto" nao cli grep -aq "glicemia" /invasao/mensageiro.db
teste "Bruno recebe e lê a mensagem de Alice" contem "Laudo 2231: glicemia 92 mg/dL" msg bruno receber
teste "Bruno responde a Alice" contem "enviada a alice" msg bruno enviar alice "Recebido, obrigado."
teste "Alice lê a resposta de Bruno" contem "Recebido, obrigado." msg alice receber
teste "envelopes entregues são removidos do servidor" contem "pendentes: 0" \
  cli python -c "import os, sqlite3; print('pendentes:', sqlite3.connect(os.environ.get('MENSAGEIRO_INVASAO', '/invasao/mensageiro.db')).execute('SELECT COUNT(*) FROM mensagens').fetchone()[0])"

echo "== Etapa 7 — ataques da Eva"
for c in sem-certificado ac-falsa publicar-como-bruno ler-servidor adulterar redirecionar repetir falsificar trocar-chave; do
  teste "ataque $c bloqueado" contem "[ataque $c] BLOQUEADO" msg eva atacar "$c"
done
teste "AC revoga o certificado de Eva e gera nova LCR" contem "revogado: serial" ac revogar --usuario eva
recarregar_proxy
teste "ataque revogado bloqueado (LCR no proxy)" contem "[ataque revogado] BLOQUEADO" msg eva atacar revogado
teste "Alice não envia para a Eva revogada" contem "revogado" msg alice enviar eva "teste"

echo "== Etapa 8 — testes unitários"
teste "testes unitários do cripto.py (pytest)" cli python -m pytest -q tests

echo
echo "$ok/$total testes aprovados"
[ "$ok" -eq "$total" ]
