# 🛡️ Network Security Scanner - Python & Nmap

Este projeto é uma ferramenta de auditoria de rede desenvolvida em Python. Ele automatiza a descoberta de dispositivos ativos (Asset Discovery) e o mapeamento de portas abertas, gerando relatórios profissionais em HTML para análise de segurança.

## 🛠️ Tecnologias e Ferramentas
* **Python 3.x**: Linguagem base para automação.
* **Nmap Engine**: Motor de varredura de rede de padrão industrial.
* **python-nmap**: Biblioteca de integração.
* **HTML/CSS**: Para geração de relatórios de auditoria amigáveis.

## 🚀 Funcionalidades
- [x] Varredura de rede local via máscara de sub-rede (/24).
- [x] Detecção de serviços e versões de software.
- [x] Identificação de Hostnames dos dispositivos na rede.
- [x] Exportação de resultados para Relatório HTML personalizado.

## 📦 Como Instalar e Rodar
Para replicar este projeto no seu ambiente:

1. Instale o [Nmap](https://nmap.org/download.html).
2. Clone este repositório.
3. Crie um ambiente virtual:
   ```powershell
   python -m venv env
   .\env\Scripts\activate