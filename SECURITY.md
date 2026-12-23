# Segurança — pack "Só os monitores"

- **Não oficial.** Não afiliado à AdGuard. O AdGuard Home oficial não
  é modificado por dentro: os monitores são um proxy reverso pequeno
  (Python, só biblioteca padrão) na frente do painel real.
- **Painel real em loopback.** Nos modos Docker e nativo, o painel
  original passa a escutar só em `127.0.0.1`; quem aparece na rede é
  o proxy, na porta escolhida. No modo `--proxy-only` o painel
  original continua acessível — feche a porta dele no firewall.
- **Métricas autenticadas e agregadas.** Os endpoints de métricas,
  temperatura e tamanho de card exigem a mesma sessão válida do
  painel e devolvem só números agregados (CPU, memória, temperatura,
  bytes por endereço de DNS). Nenhum domínio consultado, cliente ou
  segredo é exposto.
- **Sem regras de bloqueio.** A banda por DNS é medida com uma tabela
  nftables só de contadores, sem veredito/drop. DNS, listas e
  upstream não são tocados.
- **Root, com limites.** O serviço roda como root porque lê
  contadores nftables, cgroup do container e sensores sysfs. A
  unidade systemd usa `ProtectSystem=strict`, escrita só na pasta de
  estado do pack, `NoNewPrivileges` e `PrivateTmp`.
- **Backup e volta atrás.** Antes de qualquer troca há backup em
  `/var/backups/adguard-monitores/`; o container original fica
  guardado parado e o `uninstall.sh` restaura tudo. Falha no meio da
  instalação desfaz automaticamente.
- **Nada sai da sua rede.** O proxy não faz chamadas externas. O
  script avulso só baixa o zip do pack do repositório indicado
  (troque com `--pack-url`); confira o que baixou antes de rodar com
  sudo, como com qualquer instalador.
- Senhas e tokens nunca são pedidos, lidos ou guardados por este
  pack. O login continua sendo o do seu AdGuard Home.
