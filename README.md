# AdGuard Home — pack complementar "Só os monitores"

Pack **não oficial** que adiciona gráficos de monitoramento ao painel
de um [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome)
**oficial já instalado**, sem reinstalar nada e sem apagar login,
listas ou configurações de DNS.

> Crédito: ideia, requisitos e teste real de **CavaloBranco3**, junto
> com **Muse (assistente de IA)**, que ajudou a escrever o código.
> Não afiliado à AdGuard. Nenhum binário do AdGuard é redistribuído;
> o AdGuard Home é GPL-3.0 e continua sendo o seu, do jeito que está.

## O que aparece no painel

Na página inicial, ao lado dos cartões nativos, atualizando de
**1 em 1 segundo**:

- **Processador** — uso do AdGuard e do servidor, com linha laranja
  de **temperatura** (valor grande na legenda, núcleos e mín/máx).
- **Memória RAM** — consumo do AdGuard e do servidor.
- **DNS 1 / DNS 2** (um card por endereço de DNS detectado) —
  banda de **entrada ↓ e saída ↑** separada por IP, com totais.
- **Configurações → Alteração de card** — largura e altura de cada
  um dos 8 cards, salvas no servidor.

Os monitores só aparecem na página inicial, exigem login válido e
mostram só números agregados — nenhum domínio consultado é exposto.

## Instalar

Pré-requisito: AdGuard Home oficial funcionando (Docker ou nativo)
num Linux com systemd e python3.

```bash
unzip adguard-home-monitores-pack.zip
cd adguard-home-monitores-pack
sudo ./install.sh
```

Ou direto do repositório, no terminal:

```bash
git clone https://github.com/CavaloBranco3/adguard-home-monitores-pack.git
cd adguard-home-monitores-pack
sudo ./install.sh
```


Ou, quando o repositório estiver publicado, só o script:

```bash
curl -fsSLO https://raw.githubusercontent.com/CavaloBranco3/adguard-home-monitores-pack/main/install-monitores-adguard.sh
sudo bash install-monitores-adguard.sh
```

O instalador detecta o seu AdGuard (container Docker ou processo
nativo), mostra o plano e pede confirmação. Use `./install.sh
--dry-run` para só ver o plano, `--yes` para não perguntar,
`--container NOME` se houver mais de um, `--listen-port` para trocar
a porta do painel novo (padrão 8088) e `--panel-url http://IP:PORTA`
para o modo só-proxy. Veja `./install.sh --help`.

### O que ele faz, exatamente

1. **Backup antes de qualquer troca** em
   `/var/backups/adguard-monitores/<data>/` (inspect do container ou
   cópia da configuração).
2. **Docker:** o container original é guardado parado
   (`<nome>-antes-monitores-<data>`) e um novo sobe **igual** —
   mesma imagem, volumes, rede, portas de DNS e restart — só o
   painel web passa a escutar em `127.0.0.1:18088`. Login, listas e
   dados ficam nos mesmos volumes. Se o container usa recurso que o
   instalador não copia com segurança, ele para e sugere
   `--proxy-only` em vez de adivinhar.
3. **Nativo:** com configuração e unidade systemd identificadas, só
   o `http.address` muda para `127.0.0.1:18088` e o serviço
   reinicia. Sem isso, modo só-proxy.
4. Sobe o proxy dos monitores como serviço systemd
   (`adguard-monitores-proxy`) na frente do painel real.
5. Se qualquer passo falhar, **volta atrás sozinho** e restaura o
   original.

Aviso honesto: se você usa Docker Compose, um `docker compose up`
recriando o serviço desfaz a troca da porta do painel (os monitores
param de responder até rodar o instalador de novo). O modo
`--proxy-only` não mexe no container, mas o painel original continua
acessível sem monitores — feche a porta dele no firewall se quiser.

Temperatura depende de sensor exposto pelo Linux (sysfs); sem
sensor, a linha some e o resto funciona. A banda por DNS usa
contadores nftables (só contagem, nenhuma regra de bloqueio).

## Atualizar e remover

```bash
sudo ./install.sh --yes     # com o pack novo: troca só os monitores
sudo /opt/adguard-monitores/uninstall.sh   # volta ao painel original
```

O desinstalador restaura o container guardado (Docker) ou a
configuração original (nativo). Dados, login e listas nunca são
apagados. `--purge` apaga também arquivos e backups do pack.

## Segurança

Veja [SECURITY.md](SECURITY.md). Resumo: métricas só com sessão
válida, só agregados, painel real em loopback, proxy como root por
precisar de contadores/cgroup/sensores, sem escrita fora do estado
do pack.

## Licença

MIT para este pack (veja [LICENSE](LICENSE)). AdGuard Home é um
projeto separado, GPL-3.0, da AdGuard.


## Print e relatório para a equipe do AdGuard

![Dashboard com monitores (IPs locais ocultos)](docs/print-adguard-limpo.png)

Relatório detalhado do que foi alterado e onde cada parte pode entrar
no código oficial: [docs/relatorio-equipe-adguard.md](docs/relatorio-equipe-adguard.md)
e [docs/relatorio-github-v41.md](docs/relatorio-github-v41.md).
- **35 idiomas (v42):** os textos dos monitores seguem o idioma escolhido no AdGuard Home (mesma lista da v1.0.3) ou do navegador; idioma desconhecido cai no inglês e o português Brasil continua igual.
