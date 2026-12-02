# MessageSecurity

Mensageiro seguro com criptografia de ponta a ponta em Docker: PKI própria (AC raiz + intermediária), HTTPS com TLS 1.3 e mTLS via nginx, troca de chaves X25519 + HKDF, AES-256-GCM e assinaturas Ed25519.

Projeto final de Criptografia Aplicada — PUC Goiás. Autor: Eduardo Felipe Alves de Sousa — matrícula 20221002801935.

> Em construção: Etapas 1 a 5 concluídas.

## Como subir

```bash
cp .env.example .env              # troque as senhas
docker compose up -d --build
./ac.sh recriar                   # raiz, intermediária, certificado do servidor e LCR
./verificar_infra.sh              # confere as Etapas 1 a 3
```

## Como usar

```bash
for u in alice bruno; do
  ./msg.sh $u registrar --forcar                                          # chaves + arquivo cifrado + CSR
  ./ac.sh emitir usuario /troca/pedidos/$u.csr /troca/emitidos/$u.pem    # a AC intermediária emite
  ./msg.sh $u publicar                                                    # publica o pacote de chaves
done
./msg.sh alice enviar bruno "Laudo 2231: glicemia 92 mg/dL"
```

## Decisões de criptografia

**Por que a chave X25519 é efêmera, e não a mesma em todas as mensagens.** Com chaves fixas dos dois lados, o segredo X25519 entre Alice e Bruno seria sempre o mesmo: vazou uma vez, todas as mensagens do par ficam expostas. Com um par novo por mensagem, descartado logo após o envio, cada mensagem tem segredo e chave próprios, e o vazamento da chave de uma mensagem não expõe as outras. Limite: se a chave X25519 de longo prazo do destinatário vazar, as mensagens para ele podem ser abertas; sigilo futuro completo exigiria ratchet.

**Por que o cabeçalho entra como AAD, e não é cifrado.** O servidor precisa ler `de`, `para` e `id` para autorizar e entregar, e o destinatário precisa da `efemera_pub` e do `sal` para derivar a chave antes de decifrar. Como AAD, o cabeçalho fica legível, mas autenticado pelo GCM: trocar o destinatário, o carimbo de tempo, o sal ou a chave efêmera faz a decifragem falhar.

**Por que se assina o texto cifrado, e não o texto claro.** Assim o destinatário confere o remetente antes de decifrar: não gasta processamento com envelopes forjados e não expõe erros de decifragem que serviriam de oráculo para um atacante. Além disso, a assinatura fica visível no envelope; se cobrisse o texto claro, qualquer um com a chave pública de Alice (inclusive o servidor) poderia testar palpites como "positivo" ou "negativo" contra ela. E, por cobrir também o cabeçalho, ela prende o remetente a este envelope e a este destinatário.

**Por que o remetente e o destinatário entram no `info` da HKDF.** A chave derivada passa a valer só para mensagens de Alice para Bruno nesta versão do protocolo. Se o envelope for reapresentado com outro remetente ou destinatário, a chave muda e a decifragem falha. O prefixo `mensageiro-v1` evita reaproveitar a chave em outro protocolo ou em outra versão deste.

## Limitações

- Os metadados (quem fala com quem, quando e o tamanho aproximado) continuam visíveis para o servidor.
