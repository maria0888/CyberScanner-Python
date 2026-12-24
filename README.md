# CyberScanner: auditoria de rede com Nmap

![python](https://img.shields.io/badge/python-3.10%2B-blue)
![nmap](https://img.shields.io/badge/engine-Nmap-informational)
![licença](https://img.shields.io/badge/licença-MIT-lightgrey)

Ferramenta de linha de comando para inventário e auditoria de rede: descobre os dispositivos ativos de uma faixa, identifica portas abertas e versões de serviços, e gera um relatório HTML pronto para análise.

## Modos

| Comando | O que faz |
|---|---|
| `python scanner_v2.py 192.168.0.0/24` | Descoberta de dispositivos (ping scan, rápido) |
| `python scanner_v2.py 192.168.0.10 --ports 1-1024` | Portas abertas e versões de serviço (`-sV`) |
| `--saida relatorios/rede.html` | Caminho do relatório |

## Decisões de projeto

| Decisão | Por quê |
|---|---|
| Alvo validado como IP ou CIDR | Impede injeção de argumentos no Nmap e varreduras acidentais gigantes (limite de /20) |
| Nmap localizado automaticamente | Funciona no Linux, macOS e Windows sem editar o código |
| Valores do Nmap escapados no HTML | Um hostname malicioso na rede não injeta script no relatório |
| Hosts ordenados por IP | Relatório comparável entre execuções |
| Relatórios fora do repositório | Resultados de varredura revelam a rede; ficam em `relatorios/`, ignorada pelo Git |

## Rodando

1. Instale o [Nmap](https://nmap.org/download.html).
2. Instale a dependência e execute:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python scanner_v2.py 192.168.0.0/24
```

A varredura de serviços pode exigir privilégios de administrador.

## Testes

```bash
pip install pytest && pytest -q
```

## Roteiro

- [ ] Comparar duas varreduras e destacar dispositivos e portas novos
- [ ] Consultar CVEs conhecidas para as versões encontradas
- [ ] Exportar em JSON para integração com SIEM

## Aviso legal

Use apenas em redes próprias ou com autorização expressa. Varrer redes de terceiros sem permissão pode ser crime.
