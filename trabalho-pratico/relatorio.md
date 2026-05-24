# Relatório — Sistema de Mensagens Seguro (SSI G22)

## 1. Introdução

Este trabalho tem como objetivo o desenvolvimento de um sistema de comunicação seguro entre clientes, com suporte a mensagens privadas, canais peer-to-peer e grupos. A segurança é o eixo central do projeto: toda a comunicação é cifrada de ponta a ponta, a identidade de cada participante é verificada criptograficamente, e foram implementados mecanismos de forward secrecy que garantem que o comprometimento de uma chave não expõe totalmente sessões passadas. O servidor funciona como intermediário que encaminha as comunicações, mas nunca tem acesso ao conteúdo das mensagens trocadas entre clientes.

---

## 2. Arquitetura Geral

O sistema é composto por três módulos principais:

- **`server/`** - servidor TCP que autentica clientes, emite certificados e reencaminha mensagens cifradas.
- **`client/`** - cliente interativo que gere toda a criptografia de ponta a ponta localmente.
- **`common/`** - módulos partilhados de criptografia (`crypto_utils.py`) e de lógica P2P (`p2p_utils.py`).

A comunicação usa TCP simples com um protocolo de mensagens com prefixo de comprimento, o que evita problemas de fragmentação de pacotes. O recetor valida o comprimento declarado antes de alocar memória, rejeitando mensagens superiores a 10 MB, o que previne ataques de exaustão de memória por um cliente malicioso.

### 2.1 Modelo de threads do cliente

O cliente corre quatro threads concorrentes:

- **`send_loop`** - lê comandos do terminal e envia mensagens ao servidor ou ao peer P2P.
- **`receive_loop`** - aguarda e processa mensagens vindas do servidor (reencaminhadas ou de controlo).
- **`p2p_listener_loop`** - corre em permanência a aguardar ligações TCP diretas de outros clientes.
- **`p2p_receive_loop`** - arranca apenas quando uma sessão P2P fica ativa, e lê mensagens do canal direto.

A sincronização é feita com dois locks: `state_lock` protege todo o estado partilhado (conversa ativa, chaves de grupo, estado P2P, inbox), e `print_lock` garante que o output de threads diferentes não se mistura no terminal. Um `threading.Event` chamado `ready` impede que o `receive_loop` comece a processar mensagens antes do `send_loop` estar inicializado e ter mostrado o menu ao utilizador.

---

## 3. Autoridade de Certificação (CA) e Infraestrutura de Chaves

### 3.1 CA própria

Para que os clientes possam verificar a identidade uns dos outros sem um terceiro externo, o próprio servidor atua como Autoridade de Certificação(CA). No começo, o servidor verifica se já existe um par de chaves e certificado raiz em disco, se não existirem, gera-os; caso contrário, carrega-os.

A chave privada da CA é uma chave ECDSA sobre a curva SECP256R1, que oferece segurança equivalente a RSA-3072 com chaves muito mais curtas. Esta chave é guardada em disco cifrada com a passphrase do servidor (AES via `BestAvailableEncryption`), protegendo-a em caso de acesso físico ao sistema de ficheiros. O servidor pede esta passphrase no arranque e nunca a mantém em memória desnecessariamente.

O certificado raiz do servidor (auto-assinado) inclui a extensão `BasicConstraints(ca=True, critical=True)`.

### 3.2 Registo de utilizadores

Quando um novo cliente se regista, o processo envolve as seguintes etapas:

1. O cliente gera localmente um par de chaves RSA-2048 (chave pública/privada). A chave privada é **imediatamente cifrada com a password do utilizador** e guardada em disco, e nunca transmitida pela rede.

2. O cliente envia a chave pública ao servidor (já sobre o canal cifrado com a session key — ver secção 4).

3. O servidor gera um **salt aleatório de 16 bytes** (`os.urandom(16)`) e envia-o ao cliente.

4. O cliente deriva um hash da password usando **Argon2id** com os parâmetros `memory_cost=64 MB, iterations=3, lanes=4, length=32 bytes`. O Argon2id foi escolhido por ser resistente a diversos ataques. O valor de 3 iterações corresponde ao mínimo recomendado pela OWASP para Argon2id.

5. O cliente envia apenas o hash (nunca a password em claro) ao servidor, que o guarda em `data/users.json` juntamente com o salt. Este ficheiro é **cifrado em repouso** com AES-256-GCM usando uma chave derivada da passphrase do servidor via HKDF-SHA256 (`info=b"users-file-key"`). A mesma passphrase pedida no arranque para desbloquear a chave privada da CA serve para derivar deterministicamente esta chave, sem necessidade de armazenar ou pedir informação adicional. Assim, mesmo com acesso físico ao sistema de ficheiros, o ficheiro não é legível sem conhecer a passphrase do servidor.

6. O servidor emite um **certificado X.509 para o cliente**, assinado com a chave privada da CA, contendo a chave pública RSA do cliente e o seu username como `CommonName`. Este certificado é enviado ao cliente e guardado localmente.

### 3.3 Login

No login, o servidor envia o salt previamente gerado para aquele utilizador. O cliente deriva o hash com Argon2id e envia-o. O servidor compara usando `hmac.compare_digest`, que faz a comparação em tempo constante para evitar ataques de timing. Se coincidir, o login é bem-sucedido.
Caso contrário, assumesse que se trata de um cliente com más intenções e termina-se a sessão.

### 3.4 Verificação de certificados

Sempre que um cliente precisa de comunicar com outro, solicita o certificado do mesmo ao servidor. O cliente receptor verifica:

1. **Assinatura ECDSA**: confirma que o certificado foi emitido pela CA do servidor (usando a chave pública do certificado raiz guardado localmente).
2. **Validade temporal**: verifica que `not_valid_before ≤ agora ≤ not_valid_after`, rejeita certificados expirados ou ainda não válidos.

Só após esta verificação dupla é que a chave pública do outro cliente é considerada fiável e usada para cifrar mensagens.

---

## 4. Estabelecimento de Canal Seguro — Diffie-Hellman Efémero

Antes de qualquer autenticação ou troca de mensagens, cliente e servidor estabelecem uma **chave de sessão partilhada** usando ECDH (Elliptic Curve Diffie-Hellman) com chaves efémeras.

O protocolo de handshake é o seguinte:

1. O cliente gera um par de chaves EC efémero (SECP256R1) e envia a chave pública ao servidor.
2. O servidor gera o seu próprio par de chaves EC efémero e envia a chave pública ao cliente.
3. Ambos calculam o segredo partilhado ECDH: `shared_secret = private_key.exchange(ECDH(), peer_public_key)`.
4. O segredo é expandido para uma chave AES-256 usando **HKDF-SHA256** com `info=b'ecdh-session-key'` e um salt derivado de ambas as chaves públicas efémeras: `SHA-256(sorted([my_pub_bytes, peer_pub_bytes]))`. O uso de `sorted()` garante que ambos os lados produzem o mesmo salt independentemente da sua perspetiva (quem é "my" e quem é "peer"). 

Como resultado, a `derived_session_key` cifra toda a comunicação subsequente com **AES-256-GCM** usando dados autenticados adicionais (`aad=b"session-msg"`), que vinculam cada ciphertext ao contexto de sessão e impedem a reutilização de ciphertexts entre contextos diferentes. Como ambas as chaves efémeras são descartadas após o handshake, o servidor não pode reconstruir a chave de sessão de uma sessão passada.

---

## 5. Protocolo de Convite e Troca de Chaves Públicas (1:1)

Antes de dois clientes poderem trocar mensagens privadas, é necessário que cada um conheça e tenha verificado a chave pública RSA do outro. Este processo é feito através de um protocolo de convite explícito:

1. O cliente A usa `/falar B`. Como ainda não tem a chave pública de B, envia ao servidor um pedido `get_cert` para obter o certificado de B.
2. O servidor devolve o certificado de B (emitido pela CA). A verifica a assinatura ECDSA e a validade temporal do certificado antes de extrair a chave pública RSA de B.
3. A envia um `convite` ao servidor (reencaminhado para B) contendo a sua própria chave pública RSA.
4. B recebe o convite e, para verificar que aquela chave pública pertence de facto a A, pede o certificado de A ao servidor. Só após verificar o certificado é que B associa a chave pública ao utilizador A.

Este handshake mútuo garante que nenhum dos lados aceita uma chave pública sem a ter verificado contra a CA, o que impede substituições de chave por um adversário que controle o servidor.

---

## 6. Mensagens Cliente-a-Cliente via Servidor

A comunicação entre clientes usa uma **estrutura em duas camadas** que separa o que o servidor precisa de saber (a identidade do destinatário, para poder encaminhar) do que o servidor não deve poder ler (o conteúdo da mensagem).

### 6.1 Camada exterior — cifra de sessão (cliente → servidor)

Toda a comunicação entre um cliente e o servidor é cifrada com a **session key AES-256-GCM** estabelecida durante o handshake ECDH (secção 4). Isto inclui as mensagens destinadas a outros clientes: antes de serem enviadas pela rede, são embrulhadas com a session key do remetente.

O servidor **decifra esta camada exterior** com a session key do remetente para ter acesso ao **header** da mensagem — essencialmente os metadados de routing: tipo de mensagem, username do destinatário, e os dois ciphertexts end-to-end. Sem esta decifra, o servidor não saberia para quem reencaminhar.

### 6.2 Camada interior — cifra de ponta a ponta (remetente → destinatário)

O conteúdo da mensagem em si é protegido com uma **cifra híbrida** que o servidor não consegue decifrar:

1. O remetente gera uma **chave AES-256 efémera** (`os.urandom(32)`) para cada mensagem.
2. A mensagem é cifrada com AES-256-GCM usando essa chave efémera → `mensagem` (ciphertext AES-GCM).
3. A chave efémera é cifrada com a **chave pública RSA do destinatário** (RSA-OAEP) → `symmetric_key_encrypted`.

Estes dois ciphertexts fazem parte do header que o servidor vê após decifrar a camada exterior, mas **não os consegue interpretar**: `symmetric_key_encrypted` só pode ser decifrado pela chave privada RSA do destinatário (que nunca sai do dispositivo deste), e `mensagem` só pode ser decifrado com a chave efémera que está dentro de `symmetric_key_encrypted`.

### 6.3 Encaminhamento e receção

Após extrair o username do destinatário do header, o servidor **reencaminha os dois ciphertexts intactos** ao destinatário, embrulhados agora na session key deste (canal servidor → destinatário). O destinatário decifra a camada de sessão, obtém o header, e usa a sua chave privada RSA para desencriptar a chave efémera e, com ela, a mensagem.

Em suma: o servidor vê *quem fala com quem* (metadados de routing inevitáveis para o encaminhamento), mas **nunca tem acesso ao conteúdo das mensagens nem à chave efémera que as cifra**.

Antes de enviar a primeira mensagem, o remetente precisa de obter e verificar o certificado do destinatário (secção 5), o que garante que a chave pública RSA usada pertence genuinamente ao utilizador identificado pelo servidor.

---

## 7. Canal Peer-to-Peer Direto

Para conversas que não devem sequer passar pelo servidor, foi implementado um canal P2P direto entre clientes.

### 7.1 Negociação via servidor

O servidor é usado apenas para fazer a correspondência entre dois clientes que pretendem abrir um canal direto.

O socket de escuta P2P é criado no arranque do cliente com `bind(("0.0.0.0", 0))` — o sistema operativo atribui atomicamente uma porta livre e o socket fica imediatamente em escuta. A porta é lida com `getsockname()` e comunicada ao servidor. Esta abordagem elimina a janela de tempo entre a reserva e a abertura efetiva do socket (race condition TOCTOU), que existiria se a porta fosse reservada, libertada e depois reaberta num segundo passo.

1. O cliente A envia ao servidor um `p2p_request` com o seu IP, porta de escuta e uma **chave pública EC efémera**.
2. O servidor valida que o `listen_ip` declarado coincide com o IP real da ligação TCP do cliente, prevenindo que um cliente malicioso declare o IP de outro e force uma ligação P2P para uma máquina que não lhe pertence (IP spoofing).
3. Se o cliente B fizer o mesmo pedido para A, o servidor detecta o "match" e envia a cada um as informações de ligação do outro (IP, porta, chave pública EC).
4. O servidor remove imediatamente o registo de ambos os pedidos.

### 7.2 Estabelecimento da ligação direta e autenticação do canal

Com as informações recebidas, cada cliente deriva a chave de sessão P2P usando ECDH sobre as chaves efémeras trocadas (via servidor). O cliente com papel `connector` liga-se ao IP:porta do peer; o cliente com papel `listener` aguarda a ligação no seu socket de escuta.

A primeira mensagem enviada pelo `connector` é um `p2p_hello` **já cifrado com a chave ECDH derivada**, contendo o campo `from_user` com o seu username. O listener desencripta a mensagem e verifica que `from_user` coincide exatamente com o peer esperado, se não coincidir, a ligação é rejeitada e o socket fechado. Como a mensagem `p2p_hello` só pode ser decifrada por quem derivou a mesma chave ECDH (ou seja, quem possui a chave privada efémera correspondente à chave pública enviada ao servidor), esta verificação autentica implicitamente a identidade do connector sem necessitar de uma assinatura adicional.

### 7.3 Rotação de chaves P2P

Para manter forward secrecy durante uma sessão P2P longa, é implementada **rotação periódica de chave**. Esta rotação ocorre **exclusivamente entre os dois clientes**, diretamente pelo socket P2P - o servidor não é contactado nem tem qualquer papel neste processo.

O protocolo de rotação é o seguinte:

1. Após enviar `p2p_key_interval` mensagens, o iniciador gera um novo par EC efémero (`new_private`, `new_public`).
2. Guarda `new_private` em `pending_p2p_ec_private_key` (ainda não deriva a nova chave - mantém a chave atual ativa enquanto não receber resposta).
3. Envia ao peer, **cifrado com a chave atual**, uma mensagem `p2p_key_rotation` contendo a nova chave pública EC.
4. O peer recebe a mensagem, gera também um novo par EC efémero e deriva imediatamente a nova chave partilhada: `ECDH(own_new_private, initiator_new_public)` + HKDF.
5. O peer envia ao iniciador um `p2p_key_rotation_ack` com a sua nova chave pública, **cifrado com a chave antiga** (antes de a substituir). Isto garante que o iniciador consegue decifrar o ACK mesmo que tenha enviado mensagens entre o `p2p_key_rotation` e o ACK.
6. Após enviar o ACK, o peer atualiza a sua `shared_key` para a nova chave e descarta a anterior.
7. O iniciador recebe o ACK, deriva a nova chave: `ECDH(pending_new_private, peer_new_public)` + HKDF, atualiza a `shared_key` e apaga `pending_p2p_ec_private_key`.

A partir deste momento, toda a comunicação P2P usa a nova chave. As chaves efémeras anteriores são descartadas por ambos os lados, pelo que mesmo que a chave de sessão atual fosse comprometida, as mensagens trocadas anteriormente não seriam afetadas.

---

## 8. Mensagens Offline

Quando o destinatário de uma mensagem não está ligado no momento do envio, o servidor guarda a mensagem em `data/offline_msg.json`. Este ficheiro é organizado por username destinatário e contém a lista de mensagens pendentes, cada uma com o campo `from_username` do remetente.

No momento do login, o servidor verifica se existem mensagens pendentes e envia-as todas num único pacote `type: offline` (já sobre o canal cifrado). O cliente desencripta cada mensagem individualmente com a sua chave privada RSA, exatamente como faria em tempo real.

Após o utilizador ler as mensagens de um determinado remetente (comando `/ler`), o cliente envia um `ack_offline` ao servidor, que elimina do ficheiro as mensagens desse remetente para esse destinatário. Isto evita reentrega infinita e mantém o ficheiro de mensagens offline limpo.

Mensagens de grupo também são guardadas offline e entregues da mesma forma, sendo decifradas com a chave de grupo (Kg) correspondente.

Todas as escritas nos ficheiros de estado persistente (`users.json`, `offline_msg.json`, `groups.json`, `history_*.json`) são feitas de forma atómica: o novo conteúdo é escrito num ficheiro temporário no mesmo diretório e só depois movido para o destino final com `os.replace()`. Esta operação é atómica ao nível do sistema de ficheiros, pelo que uma falha no meio da escrita nunca deixa um ficheiro parcialmente corrompido - o leitor vê sempre o estado anterior ou o novo estado completo.

---

## 9. Grupos

### 9.1 Criação e convites

Qualquer cliente pode criar um grupo com `/create_group <nome> <user1> <user2> ...`. O servidor gera um `group_id` único (prefixo `group_` seguido de 16 bytes aleatórios em hexadecimal) e regista o grupo em `data/groups.json` com os campos `admin`, `sub_admin`, `members` e `needs_rekey`. Este ficheiro é **cifrado em repouso** com AES-256-GCM, usando uma chave derivada da passphrase do servidor via HKDF-SHA256 com `info=b"groups-file-key"` — chave separada da usada para `users.json`, seguindo o princípio de separação de chaves por contexto. Um atacante com acesso ao sistema de ficheiros não consegue ler a estrutura dos grupos, os seus membros nem o estado de rekey sem conhecer a passphrase do servidor.

Ao criar o grupo, o servidor valida o formato de cada username convidado e envia convites (`group_invite`) a todos os membros iniciais. Para cada convite enviado, o servidor regista o username no campo `invited` do grupo em `groups.json`, criando uma lista de membros com convite pendente. Se algum membro estiver offline, o convite é guardado para entrega diferida.

O admin, ao receber o `group_id`, **gera localmente a chave de grupo Kg** (`os.urandom(32)`) e fica a aguardar as aceitações dos membros.

### 9.2 Distribuição da chave de grupo

Quando um membro aceita o convite (`/aceitar <nome>`), o servidor verifica que esse utilizador consta da lista `invited` do grupo antes de o adicionar a `members`. Se o utilizador não tiver sido convidado, a aceitação é silenciosamente rejeitada, impedindo que qualquer cliente autenticado se junte a um grupo arbitrário sem convite. Após a verificação, o servidor remove o utilizador de `invited`, adiciona-o a `members`, e notifica o admin. O admin obtém o certificado do novo membro, verifica-o, e envia a Kg **cifrada com a chave pública RSA do membro** (RSA-OAEP). A mensagem de entrega inclui também:

- Uma **assinatura RSA-PSS** sobre `(group_id + username_destino + Kg_cifrada)`, feita com a chave privada do admin.
- O **certificado X.509 do próprio admin**, incluído no payload da mensagem.

Este último ponto é importante: o membro receptor não precisa de fazer uma viagem adicional ao servidor para obter o certificado do admin. Em vez disso, verifica diretamente o certificado incluído na mensagem contra a CA local, extrai a chave pública do admin a partir desse certificado verificado, e só então valida a assinatura. Isto fecha um possível vector de substituição de chave pública. O membro nunca usa uma chave pública que não tenha sido validada pela CA.

O processo completo no lado do membro:

1. Verifica o certificado do admin contra a CA (assinatura ECDSA + validade temporal).
2. Extrai a chave pública RSA do admin do certificado verificado.
3. Verifica a assinatura RSA-PSS sobre `(group_id + username_destino + Kg_cifrada)`.
4. Só após a dupla verificação decifra a Kg com a sua chave privada RSA.

Este processo garante autenticidade (a Kg vem de facto do admin certificado pela CA) e integridade (não foi alterada em trânsito).

### 9.3 Mensagens de grupo

As mensagens de grupo são cifradas com AES-256-GCM usando a Kg. O servidor distribui o ciphertext a todos os membros presentes; cada membro usa a sua cópia local de Kg para decifrar. O servidor nunca tem acesso ao conteúdo.

Na cifra é usado `aad=group_id.encode()`. O AAD é incluído no cálculo da tag de autenticação do GCM mas não é cifrado — é dados que ambos os lados (remetente e destinatário) conhecem e concordam. A razão de usar o `group_id` como AAD prende-se com o seguinte: imagine que dois grupos distintos partilham acidentalmente a mesma Kg (improvável, mas possível em teoria). Sem AAD, um ciphertext cifrado no grupo A seria válido no grupo B — um membro malicioso poderia reencaminhar uma mensagem de um grupo para outro e ela seria decifrada e aceite sem qualquer erro. Com o `group_id` como AAD, a tag de autenticação cobre também o identificador do grupo: ao decifrar, o GCM verifica que o AAD com que o ciphertext foi produzido é exactamente o `group_id` do grupo onde está a ser apresentado. Se não coincidir, a decifra falha e a mensagem é rejeitada.

### 9.4 Dinâmica de Admin e Sub-admin

O primeiro membro da lista de convites iniciais é designado **sub-admin**. Se o admin sair voluntariamente do grupo, o servidor promove o sub-admin a novo admin (ou, na sua ausência, o primeiro membro disponível). O novo admin recebe uma notificação e deve emitir uma nova Kg com `/rekey` para garantir que o ex-admin perde acesso futuro.

O admin tem poderes exclusivos de gestão:

- `/add_membro <grupo> <user>` - envia convite a um novo membro.
- `/expulsar <grupo> <user>` - remove um membro do grupo.
- `/rekey <grupo>` - regenera a chave de grupo.

### 9.5 Rekey (rotação de chave)

Sempre que um membro sai ou é expulso, o servidor marca o grupo com `needs_rekey = True`. Enquanto este flag estiver ativo, o servidor bloqueia o envio de novas mensagens nesse grupo, notificando o remetente com um `group_msg_blocked`. Isto força o admin a executar o rekey antes de retomar a comunicação.

O processo de rekey:

1. Admin usa `/rekey <grupo>` - o servidor responde com a lista atual de membros e limpa o flag `needs_rekey`.
2. O admin gera uma nova Kg aleatória localmente.
3. A nova Kg é **persistida em disco imediatamente** (cifrada com a chave pública RSA do próprio admin), para sobreviver a um reinício da aplicação.
4. Para cada membro, o admin obtém o certificado, verifica-o, cifra a nova Kg com a chave pública do membro e envia-a assinada.

Se o admin estava offline quando um membro saiu, ao fazer login recebe uma notificação `rekey_required` para todos os grupos que precisam de nova chave.

### 9.6 Rotação de chave de grupo por contagem de mensagens - decisão de design

Nos canais P2P e na sessão cliente-servidor, a rotação de chave é desencadeada automaticamente após um número fixo de mensagens (`p2p_key_interval` e `ephemeral_key_interval`, respetivamente). Para grupos, optou-se por um modelo **event-driven** (saída ou expulsão de membro) em vez de **message-driven**, por três razões:

1. **Custo de distribuição assimétrico.** Numa sessão P2P a rotação envolve apenas dois participantes. Num grupo com _n_ membros, o admin teria de re-encriptar a nova Kg com a chave pública RSA de cada membro individualmente (RSA-OAEP) e distribuir _n_ pacotes cifrados - o custo cresce linearmente com a dimensão do grupo.

2. **Complexidade de sincronização.** Membros podem estar offline no momento em que a rotação é desencadeada. Um protocolo de rotação periódica teria de lidar com entrega diferida da nova chave, garantindo que mensagens enviadas entre a rotação e a entrega ao membro offline ainda são decifráveis, o que introduz complexidade de gestão de estado idêntica (ou superior) ao mecanismo de `needs_rekey` já implementado.

3. **Os eventos críticos já estão cobertos.** A propriedade de segurança mais relevante em grupos é garantir que um membro removido **não acede a mensagens futuras**, e isso está assegurado pela rotação obrigatória após saída/expulsão. A rotação periódica por contagem de mensagens adicionaria custo operacional sem cobrir o caso de ameaça principal.

O admin pode ainda iniciar uma rotação manual a qualquer momento com `/rekey`, o que cobre cenários como suspeita de comprometimento da Kg sem alteração de membros.

### 9.7 Histórico de grupo

O histórico de mensagens de grupo é guardado localmente, cifrado com a mesma chave de histórico do utilizador. Para garantir que um membro não vê mensagens anteriores à sua entrada no grupo, cada entrada no grupo fica associada a um timestamp (`joined_at`). Ao abrir o histórico de um grupo, apenas as mensagens com timestamp posterior ao `joined_at` são apresentadas.

---

## 10. Histórico de Conversas

Todas as mensagens - privadas e de grupo - são guardadas localmente no ficheiro `history_<username>.json`. Este ficheiro tem a seguinte estrutura:

```json
{
  "_key": "<RSA-OAEP cifra da chave AES-256 de histórico>",
  "conversations": {
    "<peer_ou_group_id>": [
      {
        "from": "<remetente>",
        "msg": "<AES-GCM cifrado>",
        "ts": "<ISO timestamp>"
      }
    ]
  }
}
```

A **chave de histórico** é uma chave AES-256 gerada uma única vez por utilizador e guardada no próprio ficheiro cifrada com a chave pública RSA do utilizador. Assim, mesmo que alguém aceda ao ficheiro em disco, não consegue ler o histórico sem a chave privada RSA (que está protegida pela password do utilizador).

Cada entrada de histórico é cifrada individualmente com AES-256-GCM. O utilizador pode consultar o histórico com `/historico [user/grupo]` e navegar pelas mensagens mais antigas com `/ver_mais`.

---

## 11. Forward Secrecy

Forward secrecy (ou Perfect Forward Secrecy, PFS) é a propriedade que garante que o comprometimento de uma chave de longo prazo não expõe comunicações passadas. O projeto implementa PFS a vários níveis:

### 11.1 Sessão cliente-servidor (ECDH efémero)

O handshake inicial entre cliente e servidor usa exclusivamente chaves EC efémeras que são descartadas após a derivação da `derived_session_key`. Mesmo que a chave privada da CA fosse comprometida, não seria possível reconstruir nenhuma sessão passada, porque as chaves efémeras que geraram as session keys já não existem.

### 11.2 Rotação periódica da session key (cliente-servidor)

Para sessões longas, é implementada a rotação da `derived_session_key`: a cada `ephemeral_key_interval` mensagens enviadas pelo cliente, este gera um novo par EC efémero e envia a nova chave pública ao servidor. O servidor responde com a sua nova chave pública efémera. Ambos derivam uma nova session key com ECDH+HKDF e descartam a anterior. A partir desse momento, toda a comunicação usa a nova chave, limitando a quantidade de tráfego exposta caso uma session key intermédia seja comprometida.

**Rotação por contagem de mensagens, não por tempo.** A rotação é desencadeada pelo número de mensagens enviadas e não por um intervalo temporal. A razão é que o que interessa limitar é a quantidade de ciphertext cifrado com a mesma chave — não o tempo decorrido. Uma sessão inativa durante horas mas com poucas mensagens trocadas não representa maior risco do que uma sessão recém-iniciada; pelo contrário, uma sessão com muitas mensagens num curto intervalo beneficia de rotação frequente independentemente do tempo. A contagem de mensagens é também mais simples de implementar corretamente em ambiente multi-thread, sem necessidade de timers ou sincronização adicional.

**Escolha de `ephemeral_key_interval = 2`.** O intervalo foi definido como 2 mensagens, o valor mais agressivo que faz sentido acima de 1 (rotação a cada mensagem seria equivalente a gerar uma nova sessão por mensagem, sem ganho adicional dado que as chaves simétricas por mensagem no chat 1:1 já cobrem esse caso). Com `n = 2`, o volume máximo de tráfego exposto por chave de sessão é mínimo, maximizando a granularidade da forward secrecy: um atacante que comprometa uma session key intermédia acede no máximo a 2 mensagens antes de a chave ser substituída.

### 11.3 Chave simétrica por mensagem (chat 1:1)

Nas mensagens privadas entre clientes, é gerada uma **chave AES-256 aleatória por mensagem** (`os.urandom(32)`). Esta chave efémera é usada para cifrar o conteúdo e depois descartada. Mesmo que a chave privada RSA de longo prazo de um utilizador fosse comprometida no futuro, um atacante com acesso ao tráfego passado ainda teria de quebrar cada chave efémera individualmente - o que é computacionalmente inviável.

### 11.4 Rotação de chave na sessão P2P

O canal P2P direto implementa igualmente rotação periódica de chave: a cada `p2p_key_interval` mensagens, é feito um novo ECDH com chaves efémeras frescas, substituindo a chave de sessão P2P anterior. O protocolo de rotação inclui um mecanismo de ACK para garantir que a transição é coordenada e que mensagens em trânsito no momento da rotação não são perdidas.

### 11.5 Chave de grupo renovável (rekey)

A chave de grupo Kg não é permanente: sempre que a composição do grupo muda (membro saiu ou foi expulso), o admin é forçado a gerar uma nova Kg e distribuí-la apenas aos membros atuais. Membros removidos perdem o acesso a mensagens futuras, e as chaves antigas são descartadas. Esta propriedade é frequentemente denominada **post-compromise security** ou forward secrecy ao nível de grupo.

---

## 12. Resumo das Primitivas Criptográficas Utilizadas

| Objetivo                                 | Primitiva                                      |
| ---------------------------------------- | ---------------------------------------------- |
| Chaves de longa duração do servidor (CA) | ECDSA SECP256R1                                |
| Chaves de longa duração dos clientes     | RSA-2048                                       |
| Handshake e session key                  | ECDH SECP256R1 + HKDF-SHA256 com salt canónico |
| Cifra de sessão (cliente-servidor)       | AES-256-GCM (AAD: `"session-msg"`)             |
| Cifra de mensagens privadas (payload)    | AES-256-GCM com chave efémera por mensagem     |
| Cifra de mensagens de grupo              | AES-256-GCM com Kg (AAD: `group_id`)           |
| Cifra de chave efémera/Kg (key wrapping) | RSA-OAEP SHA-256                               |
| Assinatura da entrega de Kg              | RSA-PSS SHA-256                                |
| Hash de password                         | Argon2id (64 MB, 3 iter, 4 lanes)              |
| Cifra de `users.json` em repouso         | AES-256-GCM (chave via HKDF-SHA256, `info=b"users-file-key"`)  |
| Cifra de `groups.json` em repouso        | AES-256-GCM (chave via HKDF-SHA256, `info=b"groups-file-key"`) |
| Comparação de hashes                     | `hmac.compare_digest` (tempo constante)        |
| Certificados                             | X.509 v3 assinados com ECDSA SHA-256           |
| Verificação de certificados              | Assinatura ECDSA + validade temporal           |

---

## 13. Permissões do Sistema de Ficheiros

Em sistemas Unix, as permissões de ficheiro controlam quem pode ler, escrever ou executar cada ficheiro, separadamente para o proprietário, o grupo e os restantes utilizadores. A notação octal resume as três categorias: `600` significa leitura e escrita apenas para o proprietário (nenhum acesso para grupo ou outros); `644` acrescenta leitura para todos; `700` aplica o mesmo princípio a diretórios, impedindo que outros utilizadores listem o seu conteúdo mesmo que conheçam o caminho.

Num ambiente de produção ou numa máquina partilhada, os ficheiros sensíveis do sistema deveriam ter as seguintes permissões:

| Ficheiro | Permissão | Justificação |
| ------------------------------------------- | --------- | ------------ |
| `certs/ca_pkey.pem`                         | `600`     | Chave privada da CA, cifrada com a passphrase do servidor. `600` garante que nenhum outro utilizador do sistema consegue sequer ler o ficheiro — a passphrase não basta se o ficheiro for exfiltrado, mas remove esse vetor. O comprometimento desta chave permitiria forjar certificados de qualquer cliente. |
| `certs/pk_*.pem`                            | `600`     | Chaves privadas dos clientes, cifradas com a password de cada utilizador. A cifra protege o conteúdo, mas `600` impede que outros processos ou utilizadores copiem o ficheiro e tentem ataques de dicionário offline sobre a password. |
| `data/users.json`                           | `600`     | Cifrado com AES-256-GCM (chave derivada da passphrase do servidor). Mesmo cifrado, `600` aplica defesa em profundidade: um atacante sem acesso ao ficheiro não pode sequer tentar decifrar, independentemente de encontrar uma vulnerabilidade futura na cifra. |
| `data/groups.json`                          | `600`     | Cifrado com AES-256-GCM (chave derivada da passphrase do servidor). `600` aplica defesa em profundidade, tal como `users.json`. |
| `data/offline_msg.json`                     | `600`     | Não contém conteúdo de mensagens em claro, mas revela o grafo social — quem tem mensagens pendentes de quem. Esta informação tem valor para um atacante mesmo sem acesso ao conteúdo cifrado. |
| `certs/ca_cert.pem`, `certs/ca_*.pem`       | `644`     | Certificados públicos, por definição destinados a ser partilhados. Qualquer cliente que se ligue ao servidor recebe este certificado para verificar a CA. Não há razão para restringir a leitura. |
| `data/`, `certs/`                           | `700`     | Sem `700` nas diretórias, um utilizador sem permissão para ler os ficheiros individuais poderia listar os nomes dos ficheiros presentes — revelando, por exemplo, que existem chaves privadas para determinados utilizadores. `700` elimina essa fuga de metadados. |

No contexto deste projeto, executado numa máquina de desenvolvimento pessoal com um único utilizador, as permissões por omissão do sistema operativo são aceitáveis. A tabela acima documenta as boas práticas que seriam aplicadas num cenário de produção.

---

## 14. Limitações da Solução

Esta secção identifica as limitações inerentes às escolhas de design efetuadas, distinguindo-as de funcionalidades não implementadas por falta de tempo.

### 14.1 Exposição de metadados ao servidor

A solução garante confidencialidade e integridade do **conteúdo** das mensagens, mas o servidor continua a ter acesso aos **metadados de comunicação**: quem fala com quem, a que horas, e a frequência das mensagens. Isto é uma consequência inevitável do modelo cliente-servidor com encaminhamento centralizado, sem conhecer o destinatário, o servidor não pode entregar a mensagem. Um adversário que comprometa o servidor, ou o próprio servidor caso se comporte de forma maliciosa além do modelo "honesto mas curioso", pode inferir o grafo social dos utilizadores mesmo sem aceder ao conteúdo.

### 14.2 Ausência de revogação de certificados

Não existe mecanismo de revogação de certificados (CRL ou OCSP). Se a chave privada RSA de um cliente for comprometida, o certificado correspondente permanece válido até à sua data de expiração (6 meses). Durante esse período, um atacante com a chave privada comprometida poderia autenticar-se como o utilizador legítimo. A solução para este problema passaria por implementar uma lista de revogação mantida pelo servidor, o que introduziria complexidade adicional na verificação de certificados.

### 14.3 KDF sem custo computacional para a chave de `users.json`

A chave AES-256 que cifra `data/users.json` em repouso é derivada da passphrase do servidor usando HKDF-SHA256, que é uma função rápida sem fator de custo computacional. Embora o conteúdo do ficheiro (hashes Argon2id) ofereça proteção robusta contra ataques de dicionário sobre as passwords dos utilizadores, a própria passphrase do servidor estaria sujeita a ataques de dicionário mais rápidos caso o ficheiro fosse exfiltrado. Uma solução mais robusta usaria Argon2id ou PBKDF2 também para derivar esta chave.

### 14.4 Forward secrecy limitada no histórico local

O histórico de conversas é cifrado com uma **chave de histórico fixa** por utilizador, guardada cifrada com a chave pública RSA do utilizador. Esta chave não roda. Isto significa que se a chave privada RSA de um utilizador for comprometida no futuro, um atacante que também tenha acesso ao ficheiro de histórico em disco consegue decifrar todas as conversas passadas. A solução ideal usaria derivação de chave por período ou por conversa, mas isso aumentaria significativamente a complexidade de gestão do histórico.

---

## 15. Conclusão

O desenvolvimento deste projeto permitiu consolidar e aplicar em contexto prático os conteúdos abordados na disciplina de Segurança de Sistemas Informáticos. Conceitos como o estabelecimento de canais seguros por ECDH, a autenticação por certificados X.509, a cifra autenticada com AES-GCM, o hashing seguro de passwords com Argon2id e os mecanismos de forward secrecy deixaram de ser apenas matéria teórica para passar a ser decisões de design concretas com implicações reais no comportamento do sistema.

O trabalho obrigou também a pensar em segurança de forma transversal, não apenas na criptografia em si, mas em aspectos como a proteção de ficheiros, a prevenção de race conditions no acesso a sockets, a resistência a ataques de timing na comparação de hashes, ou a atomicidade das escritas em disco. Cada uma destas preocupações surgiu naturalmente durante a implementação, o que tornou evidente que segurança não é uma funcionalidade isolada mas uma propriedade que atravessa todas as camadas do sistema.

Em suma, o projeto constituiu uma oportunidade de traduzir fundamentos criptográficos em código funcional, desenvolvendo simultaneamente a capacidade de justificar e documentar as escolhas de design à luz dos modelos de ameaça relevantes.
