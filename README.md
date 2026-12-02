# MessageSecurity

Mensageiro seguro com criptografia de ponta a ponta em Docker: PKI própria (AC raiz + intermediária), HTTPS com TLS 1.3 e mTLS via nginx, troca de chaves X25519 + HKDF, AES-256-GCM e assinaturas Ed25519.

Projeto final de Criptografia Aplicada — PUC Goiás (Escola Politécnica).
Autor: Eduardo Felipe Alves de Sousa — matrícula 20221002801935.

## Cenário

A Rede Cerrado Saúde (fictícia) troca laudos e resultados de exames entre médicos, laboratórios e recepção. O mensageiro roda num provedor de nuvem que **não pode ler o conteúdo das mensagens** (LGPD, art. 5º, II e art. 46). Por isso o servidor é tratado como não confiável para o conteúdo: a segurança acompanha a mensagem do remetente ao destinatário, e não depende só do HTTPS.

## Arquitetura

```
             rede "mensageiro"                         rede "interna"
┌──────────────────────┐   HTTPS + mTLS    ┌──────────────┐   HTTP + X-SSL-*   ┌────────────────────┐
│ cliente              │ ────────────────▶ │ proxy        │ ─────────────────▶ │ servidor           │
│ Alice, Bruno, Eva    │   porta 8443      │ nginx        │                    │ Flask + SQLite     │
│ chaves cifradas      │                   │ TLS 1.3, LCR │                    │ só dados públicos  │
└──────────────────────┘                   └──────────────┘                    │ ou cifrados        │
          ▲                                       ▲                            └────────────────────┘
          │ certificados, LCR                     │ cadeia, LCR, certificado do servidor
          │                    ┌──────────────────┴───┐
          └────────────────────│ ac (OpenSSL)         │
                               │ raiz → intermediária │
                               └──────────────────────┘
```

| Serviço | Papel | Redes |
| --- | --- | --- |
| `ac` | AC raiz (usada só para criar a intermediária) e AC intermediária (emite e revoga) | mensageiro |
| `proxy` | nginx: termina o TLS 1.3, exige certificado de cliente, aplica a LCR e repassa a identidade | mensageiro, interna |
| `servidor` | Flask + SQLite: diretório de chaves públicas e caixas de envelopes cifrados | interna |
| `cliente` | CLI em Python (`mensageiro.py`) usada por Alice, Bruno e Eva | mensageiro |

- Só a porta **8443** do proxy é publicada. O servidor usa `expose` e fica só na rede `interna`: o cliente não consegue falar com ele sem passar pelo proxy (e, portanto, sem certificado).
- Chaves privadas e senhas não estão na imagem nem no repositório: ficam em volumes, cifradas, e as senhas das ACs vêm do `.env` só na hora de rodar cada script.

| Volume | Conteúdo |
| --- | --- |
| `ac_dados` | chaves cifradas das ACs, `index.txt`, `serial` |
| `publico` | `raiz.pem`, `intermediaria.pem`, `cadeia.pem`, LCRs (somente leitura no proxy e no cliente) |
| `proxy_tls` | certificado, chave cifrada e senha do servidor |
| `troca` | CSRs dos usuários e certificados emitidos |
| `servidor_dados` | banco SQLite do servidor (montado no cliente em `/invasao` só para os ataques) |
| `dados_alice`, `dados_bruno`, `dados_eva` | arquivo de chaves cifrado, chaves fixadas, ids recebidos e log de cada usuário |

## Requisitos

- Docker com Docker Compose v2.
- Os scripts (`ac.sh`, `msg.sh`, `testar.sh`, `verificar_infra.sh`) são bash: no Windows, use o **Git Bash** ou o **WSL**.

## Como subir

```bash
cp .env.example .env              # troque as senhas
docker compose up -d --build      # sobe os 4 serviços (o proxy espera os certificados)
./ac.sh recriar                   # cria raiz, intermediária, certificado do servidor e LCR
docker compose ps                 # os 4 em execução
./verificar_infra.sh              # opcional: confere as Etapas 1 a 3
```

## Como usar

Registro de um usuário (a chave é gerada dentro do cliente; só o CSR vai para a AC):

```bash
./msg.sh alice registrar                                                     # 3 pares de chaves + arquivo cifrado + CSR
./ac.sh emitir usuario /troca/pedidos/alice.csr /troca/emitidos/alice.pem   # a AC intermediária emite
./msg.sh alice publicar                                                      # publica o pacote de chaves assinado
```

Para registrar os três de uma vez:

```bash
for u in alice bruno eva; do
  ./msg.sh $u registrar --forcar
  ./ac.sh emitir usuario /troca/pedidos/$u.csr /troca/emitidos/$u.pem
  ./msg.sh $u publicar
done
```

Mensagens:

```bash
./msg.sh alice enviar bruno "Laudo 2231: glicemia 92 mg/dL"
./msg.sh bruno receber
./msg.sh bruno enviar alice "Recebido, obrigado."
./msg.sh alice receber
```

| Comando | O que faz |
| --- | --- |
| `registrar [--forcar]` | gera os pares P-256, Ed25519 e X25519, grava o arquivo cifrado e o CSR |
| `publicar` | guarda o certificado emitido e publica o pacote de chaves no servidor |
| `diretorio` | lista quem publicou chaves |
| `diagnostico [--sem-certificado]` | mostra a versão do TLS e a identidade que o servidor recebeu |
| `enviar <destinatario> <texto> [--aceitar-nova-chave]` | envia mensagem cifrada de ponta a ponta |
| `receber` | baixa, verifica e decifra as mensagens pendentes |
| `atacar <cenario\|todos>` | executa os cenários da atacante Eva |

O `./msg.sh` lê as senhas dos usuários de teste do `.env`. Sem ele, a senha é pedida no terminal:
`docker compose exec cliente python mensageiro.py alice receber`.

Outros comandos úteis:

```bash
./ac.sh revogar --usuario eva          # revoga, gera nova LCR e recarrega o proxy
./msg.sh eva atacar todos              # os 9 ataques que não dependem da revogação
./msg.sh eva atacar revogado           # depois de revogar a Eva

# envelope como o servidor o guarda (o texto não aparece)
docker compose exec -T servidor python -c "import sqlite3; [print(l[0]) for l in sqlite3.connect('/dados/mensageiro.db').execute('select envelope from mensagens')]"

# extensões de um certificado de usuário
docker compose exec -T ac openssl x509 -in /troca/emitidos/alice.pem -noout -text
```

## Testes

```bash
docker compose up -d --build
./testar.sh                       # recria a AC, registra os 3 usuários, troca mensagens e roda os ataques
```

O `testar.sh` não precisa de `.env` nem de intervenção manual: gera senhas aleatórias, imprime `OK` ou `FALHOU` por teste e termina com o total aprovado (detalhes em `testar.log`). Ele também roda os testes unitários do `cripto.py` com pytest (`docker compose exec -T cliente python -m pytest -q tests`).

## Como funciona

### PKI (Etapa 2)

- **AC raiz**: ECDSA P-384, autoassinada, 10 anos, `CA:TRUE` e `keyCertSign, cRLSign`. A chave é usada só para emitir a intermediária e a LCR da própria raiz.
- **AC intermediária**: ECDSA P-256, `CA:TRUE, pathlen:0`. Emite e revoga todos os certificados do dia a dia.
- **Servidor**: SAN `DNS:mensageiro.lab`, `serverAuth`, 90 dias. **Usuários**: `clientAuth`, CN = identificador, e-mail no SAN.
- O `emitir.sh` recusa CSR com assinatura inválida (prova de posse) e CSR que peça `CA:TRUE`; as extensões vêm sempre da configuração da AC (`copy_extensions = none`), nunca do CSR.
- Toda chave privada em disco é cifrada com senha.

### Transporte (Etapa 3)

O nginx aceita só TLS 1.3, exige certificado de cliente da cadeia do projeto (`ssl_verify_client on`, `ssl_verify_depth 2`) e aplica as LCRs da raiz e da intermediária. A identidade vai ao servidor por `X-SSL-Verify`, `X-SSL-Subject` e `X-SSL-Serial` (o `proxy_set_header` sobrescreve qualquer valor forjado pelo cliente); o servidor recusa tudo que não for `SUCCESS`.

### Chaves dos usuários (Etapa 4)

O `registrar` gera três pares: P-256 (certificado e mTLS), Ed25519 (assinatura) e X25519 (troca de chaves). As privadas ficam num único arquivo cifrado com AES-256-GCM, com chave derivada da senha por scrypt (`n = 2^15, r = 8, p = 1`, sal de 16 bytes) e o identificador do usuário como AAD. O pacote público (identificador, chaves públicas, certificado e data) é assinado com Ed25519, e a chave do certificado assina as chaves Ed25519 e X25519 (vínculo). O servidor só aceita a publicação se o CN do certificado do mTLS for o identificador do pacote.

### Envelope (Etapa 5)

```
envelope = {
  cabecalho:  { versao, de, para, id, momento, efemera_pub, sal },
  nonce:      12 bytes,
  cifrado:    AES-256-GCM(chave, nonce, texto, AAD = cabeçalho),
  assinatura: Ed25519( len(cabeçalho) || cabeçalho || nonce || cifrado )
}
chave = HKDF-SHA256( X25519(efêmera, X25519 do destinatário), sal, info = "mensageiro-v1|de|para" )
```

O `id` são 16 bytes aleatórios em hexadecimal, porque ele vai na URL de confirmação de recebimento (`DELETE /mensagens/<id>`).

Antes de cifrar, o cliente baixa o pacote do destinatário e valida tudo localmente, sem confiar no servidor: cadeia até a raiz do projeto, validade, LCR, nome do certificado, vínculo e assinatura do pacote. As chaves do destinatário ficam fixadas (SHA-256) na primeira utilização; se mudarem, o envio para com um alerta até haver confirmação explícita.

### Recebimento (Etapa 6)

| Nº | Verificação | Ataque que impede |
| --- | --- | --- |
| 1 | o destinatário do cabeçalho é o próprio usuário | envelope redirecionado |
| 2 | pacote do remetente válido: cadeia, validade, LCR e chave fixada | substituição de chave, certificado revogado |
| 3 | assinatura Ed25519 confere | falsificação de remetente, adulteração |
| 4 | carimbo de tempo entre 7 dias atrás e 5 minutos no futuro | mensagens antigas reapresentadas |
| 5 | `id` ainda não recebido (registro local) | repetição |
| 6 | decifragem AES-GCM com o cabeçalho como AAD | adulteração do cifrado ou do cabeçalho |

A mensagem só é exibida se as seis passarem; senão é descartada e o motivo vai para a tela (curto) e para `/dados/<usuario>/mensageiro.log` (detalhes técnicos).

### Ataques (Etapa 7)

| Cenário | O que Eva faz | Quem bloqueia |
| --- | --- | --- |
| `sem-certificado` | conecta sem certificado de cliente | proxy (HTTP 400) |
| `ac-falsa` | cria a própria AC e um certificado `CN=alice` | proxy (HTTP 400) |
| `publicar-como-bruno` | publica um pacote com o identificador `bruno` | servidor (HTTP 403) |
| `ler-servidor` | lê o banco do servidor | cifragem de ponta a ponta: nenhum texto legível |
| `adulterar` | altera um byte do cifrado de um envelope de Alice | Bruno (assinatura inválida) |
| `redirecionar` | move um envelope de Alice → Eva para a caixa de Bruno | Bruno (destinatário não confere) |
| `repetir` | reenvia a Bruno um envelope já entregue | Bruno (mensagem repetida) |
| `falsificar` | manda a Bruno uma mensagem "de alice" assinada com a chave dela | servidor (403) e Bruno (assinatura inválida) |
| `trocar-chave` | troca no servidor o pacote de Bruno pelo dela | Alice (alerta de chave alterada) |
| `revogado` | tenta conectar depois de revogada | proxy, pela LCR (HTTP 400) |

Os cenários que exigem servidor invadido (ler o banco, trocar pacote, alterar ou reinserir envelopes) acessam direto o volume do servidor, montado no cliente em `/invasao`: mesmo com o servidor comprometido, o sigilo e a autenticidade das mensagens se mantêm.

## Decisões de criptografia

**Por que a chave X25519 é efêmera, e não a mesma em todas as mensagens.** Com chaves fixas dos dois lados, o segredo X25519 entre Alice e Bruno seria sempre o mesmo: vazou uma vez, todas as mensagens do par ficam expostas. Com um par novo por mensagem, descartado logo após o envio, cada mensagem tem segredo e chave próprios, e o vazamento da chave de uma mensagem não expõe as outras. Limite: se a chave X25519 de longo prazo do destinatário vazar, as mensagens para ele podem ser abertas; sigilo futuro completo exigiria ratchet (extensão opcional do enunciado).

**Por que o cabeçalho entra como AAD, e não é cifrado.** O servidor precisa ler `de`, `para` e `id` para autorizar e entregar, e o destinatário precisa da `efemera_pub` e do `sal` para derivar a chave antes de decifrar. Como AAD, o cabeçalho fica legível, mas autenticado pelo GCM: trocar o destinatário, o carimbo de tempo, o sal ou a chave efêmera faz a decifragem falhar.

**Por que se assina o texto cifrado, e não o texto claro.** Assim o destinatário confere o remetente antes de decifrar: não gasta processamento com envelopes forjados e não expõe erros de decifragem que serviriam de oráculo para um atacante. Além disso, a assinatura fica visível no envelope; se cobrisse o texto claro, qualquer um com a chave pública de Alice (inclusive o servidor) poderia testar palpites como "positivo" ou "negativo" contra ela. E, por cobrir também o cabeçalho, ela prende o remetente a este envelope e a este destinatário.

**Por que o remetente e o destinatário entram no `info` da HKDF.** A chave derivada passa a valer só para mensagens de Alice para Bruno nesta versão do protocolo. Se o envelope for reapresentado com outro remetente ou destinatário, a chave muda e a decifragem falha (coberto por teste: `InvalidTag`). O prefixo `mensageiro-v1` evita reaproveitar a chave em outro protocolo ou em outra versão deste.

Outras decisões:

- **Verificar a assinatura antes de decifrar**, pela mesma razão do oráculo acima (ordem da Etapa 6).
- **Fixação de chaves conferida antes das demais validações**, para o alerta aparecer sempre que as chaves de um contato mudarem.
- **Redes separadas**: o enunciado pede, na Etapa 1, que o cliente alcance o servidor pelo nome. A partir da Etapa 3 o servidor fica só na rede `interna`, porque, se o cliente falasse direto com ele, poderia forjar os cabeçalhos `X-SSL-*` e se passar por outro usuário. Assim vale a regra "somente o proxy é alcançável pelo cliente".
- **Bibliotecas consolidadas**: todas as operações usam `cryptography` e OpenSSL; nenhum algoritmo é implementado à mão.

## Limitações

- **Metadados**: o servidor (provedor de nuvem e TI) vê quem fala com quem, quando e o tamanho aproximado das mensagens. Esconder metadados exige técnicas fora do escopo do trabalho.
- **Sigilo futuro parcial**: a chave efêmera protege uma mensagem da outra, mas o vazamento da chave X25519 de longo prazo do destinatário expõe as mensagens enviadas a ele.
- **Chaves na memória**: o Python não garante apagar dados da memória; o código descarta as referências (`del`), mas isso não é uma limpeza garantida.
- **Senha da chave do servidor**: o nginx lê a senha de um arquivo (`ssl_password_file`) no volume do proxy.
- **Fixação no primeiro contato**: a primeira chave vista de um contato é aceita se o certificado for válido; a validação da cadeia e da LCR reduz esse risco.
- **Revogação**: vale depois do reload do proxy (feito pelo `ac.sh`) e depende de a LCR estar dentro da validade (30 dias para a intermediária).
- **Senhas dos usuários no `.env`**: só para a demonstração com o `msg.sh`; em uso real a senha é digitada.
- **Servidor de desenvolvimento do Flask**: suficiente para o protótipo, não para produção.

## Estrutura do repositório

```
MessageSecurity/
├── docker-compose.yml
├── .env.example            senhas (copie para .env)
├── ac.sh                   roda os scripts da AC com as senhas do .env
├── msg.sh                  roda o mensageiro.py no cliente
├── testar.sh               testes de ponta a ponta (Etapa 8)
├── verificar_infra.sh      confere as Etapas 1 a 3
├── ac/
│   ├── Dockerfile
│   ├── openssl/            raiz.cnf, intermediaria.cnf
│   └── scripts/            criar_raiz, criar_intermediaria, emitir, emitir_servidor,
│                           revogar, gerar_lcr, recriar, comum
├── proxy/nginx.conf
├── servidor/               Dockerfile, app.py, requirements.txt
└── cliente/
    ├── Dockerfile, requirements.txt
    ├── mensageiro.py       interface de linha de comando
    ├── cripto.py           funções criptográficas
    ├── rede.py             sessão HTTPS com mTLS
    ├── ataques.py          cenários da Eva
    └── tests/test_cripto.py
```

## Vídeo de demonstração

_Link do vídeo (YouTube não listado, Google Drive ou OneDrive): adicionar aqui._
