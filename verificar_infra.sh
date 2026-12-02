#!/usr/bin/env bash
# Confere as Etapas 1 a 3 (ambiente Docker, PKI e HTTPS com mTLS) com um certificado de teste.
# Pré-requisitos: .env preenchido, "docker compose up -d --build" e "./ac.sh recriar".
# Uso: ./verificar_infra.sh
set -u
cd "$(dirname "$0")"

# Git Bash (Windows): impede que caminhos como /publico virem C:/Program Files/Git/publico
export MSYS_NO_PATHCONV=1

ok=0; total=0
teste() {  # teste "descrição" comando [argumentos...]  -> passa se o comando sair com 0
  local descricao="$1"; shift
  total=$((total + 1))
  if "$@" >>verificar_infra.log 2>&1; then
    echo "OK      $descricao"; ok=$((ok + 1))
  else
    echo "FALHOU  $descricao   (detalhes em verificar_infra.log)"
  fi
}
nao() { ! "$@"; }
# A AC precisa recusar com a mensagem RECUSADO (não basta falhar por outro motivo)
recusa() { local saida; saida="$(bash ./ac.sh "$@" 2>&1)"; echo "$saida"; echo "$saida" | grep -q RECUSADO; }

CLI=(docker compose exec -T cliente)
URL=https://mensageiro.lab:8443/eu
: > verificar_infra.log

# Código HTTP de uma chamada feita de dentro do cliente (argumentos extras vão para o curl)
http() { "${CLI[@]}" curl -s -o /dev/null -w '%{http_code}' --cacert /publico/raiz.pem "$@" "$URL"; }
http_e()     { [ "$(http "${@:2}")" = "$1" ]; }
corpo_tem()  { "${CLI[@]}" curl -s --cacert /publico/raiz.pem "${@:2}" "$URL" | grep -q "$1"; }

echo "== Etapa 1 — ambiente Docker"
teste "4 serviços em execução" \
  bash -c '[ "$(docker compose ps --status running --services | wc -l)" -eq 4 ]'
teste "proxy alcança o servidor pela rede interna" \
  bash -c 'docker compose exec -T proxy wget -qO- http://servidor:8000/saude | grep -q ok'
teste "cliente NÃO alcança o servidor diretamente" \
  nao "${CLI[@]}" curl -s -m 3 http://servidor:8000/saude
teste "hospedeiro NÃO alcança a porta 8000" \
  nao curl -s -m 3 http://localhost:8000/saude

echo "== Etapa 2 — PKI"
teste "cadeia do servidor confere até a raiz" \
  bash -c 'docker compose exec -T ac openssl verify -CAfile /publico/raiz.pem -untrusted /publico/intermediaria.pem /proxy_tls/servidor_cadeia.pem | grep -q OK'
teste "intermediária com pathlen:0" \
  bash -c 'docker compose exec -T ac openssl x509 -in /publico/intermediaria.pem -noout -text | grep -q "pathlen:0"'
teste "chave da raiz protegida por senha" \
  nao docker compose exec -T ac openssl pkey -in /ac/raiz/chave.pem -passin pass: -noout

# Certificado de teste: chave gerada DENTRO do cliente; só o CSR vai para a AC
"${CLI[@]}" sh -c 'mkdir -p /troca/pedidos /troca/emitidos /tmp/teste && openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /tmp/teste/teste.key -subj /CN=teste -out /troca/pedidos/teste.csr' >>verificar_infra.log 2>&1
teste "emite certificado de usuário a partir do CSR" \
  bash ./ac.sh emitir usuario /troca/pedidos/teste.csr /troca/emitidos/teste.pem
teste "certificado de usuário com clientAuth e e-mail no SAN" \
  bash -c 'docker compose exec -T ac openssl x509 -in /troca/emitidos/teste.pem -noout -text | grep -q "TLS Web Client Authentication" && docker compose exec -T ac openssl x509 -in /troca/emitidos/teste.pem -noout -text | grep -q "email:teste@"'

# CSR adulterado: inverte um bit da assinatura
"${CLI[@]}" python -c 'import base64;p=open("/troca/pedidos/teste.csr").read().split("\n");d=bytearray(base64.b64decode("".join(p[1:-2])));d[-5]^=1;open("/troca/pedidos/adulterado.csr","w").write(p[0]+"\n"+base64.encodebytes(bytes(d)).decode()+p[-2]+"\n")' >>verificar_infra.log 2>&1
teste "CSR adulterado é recusado" \
  recusa emitir usuario /troca/pedidos/adulterado.csr /troca/emitidos/adulterado.pem
"${CLI[@]}" openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /tmp/teste/ca.key -subj /CN=malicioso -addext basicConstraints=critical,CA:TRUE -out /troca/pedidos/ca_true.csr >>verificar_infra.log 2>&1
teste "CSR pedindo CA:TRUE é recusado" \
  recusa emitir usuario /troca/pedidos/ca_true.csr /troca/emitidos/ca_true.pem

echo "== Etapa 3 — HTTPS com TLS 1.3 e mTLS"
CERT=(--cert /troca/emitidos/teste.pem --key /tmp/teste/teste.key)
teste "sem certificado de cliente -> 400" http_e 400
teste "com certificado válido -> 200" http_e 200 "${CERT[@]}"
teste "servidor recebe a identidade CN=teste" corpo_tem '"usuario":"teste"' "${CERT[@]}"
teste "cabeçalho X-SSL-Subject forjado é ignorado" \
  corpo_tem '"usuario":"teste"' "${CERT[@]}" -H "X-SSL-Subject: CN=alice"
teste "TLS 1.2 é recusado" \
  nao "${CLI[@]}" curl -s --tls-max 1.2 --cacert /publico/raiz.pem "${CERT[@]}" "$URL"
teste "s_client: TLSv1.3 e cadeia de 3 níveis" \
  bash -c 's=$(docker compose exec -T cliente sh -c "openssl s_client -connect mensageiro.lab:8443 -servername mensageiro.lab -CAfile /publico/raiz.pem </dev/null 2>&1"); echo "$s"; echo "$s" | grep -q "TLSv1.3" && echo "$s" | grep -q "depth=2"'

# Certificado de outra AC com o nome alice
"${CLI[@]}" bash -c 'cd /tmp/teste && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout falsa.key -out falsa.pem -subj /CN=AC-falsa -days 1 -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null && openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout alice_falsa.key -subj /CN=alice -out alice_falsa.csr 2>/dev/null && openssl x509 -req -in alice_falsa.csr -CA falsa.pem -CAkey falsa.key -out alice_falsa.pem -days 1 -extfile <(printf "extendedKeyUsage=clientAuth\n") 2>/dev/null' >>verificar_infra.log 2>&1
teste "certificado de AC falsa -> 400" \
  http_e 400 --cert /tmp/teste/alice_falsa.pem --key /tmp/teste/alice_falsa.key

bash ./ac.sh revogar --usuario teste >>verificar_infra.log 2>&1
sleep 1
teste "certificado revogado -> 400" http_e 400 "${CERT[@]}"

# Limpeza dos arquivos de teste
"${CLI[@]}" sh -c 'rm -rf /tmp/teste /troca/pedidos/teste.csr /troca/pedidos/adulterado.csr /troca/pedidos/ca_true.csr /troca/emitidos/teste.pem' >>verificar_infra.log 2>&1

echo
echo "$ok/$total verificações aprovadas"
[ "$ok" -eq "$total" ]
