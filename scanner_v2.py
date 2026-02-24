# -*- coding: utf-8 -*-
import nmap
import os
import socket
from datetime import datetime

def executar_varredura_rede(rede):
    # Caminho do motor Nmap
    caminho_nmap = r'C:\Program Files (x86)\Nmap\nmap.exe'
    
    try:
        if not os.path.exists(caminho_nmap):
            print(f"[!] ERRO: Nmap não encontrado em {caminho_nmap}")
            return

        nm = nmap.PortScanner(nmap_search_path=(caminho_nmap,))
        
        print(f"\n" + "="*50)
        print(f" AGENTE DE AUDITORIA DE REDE LOCAL")
        print(f" Alvo: {rede}")
        print(f" Inicio: {datetime.now().strftime('%H:%M:%S')}")
        print("="*50)
        print("[...] Varrendo a rede em busca de dispositivos ativos. Aguarde...")

        # -sn: Host Discovery (vê quem está online sem escanear portas ainda, para ser rápido)
        # Se quiser algo mais profundo em todos, use: '-sV -Pn'
        nm.scan(hosts=rede, arguments='-sn')

        # Preparando o HTML
        html = """
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <style>
                body { font-family: sans-serif; background: #1e1e2e; color: #cdd6f4; padding: 20px; }
                .card { background: #313244; border-radius: 10px; padding: 20px; margin-bottom: 15px; border-left: 5px solid #89b4fa; }
                h1 { color: #89b4fa; }
                .ip { font-weight: bold; color: #fab387; }
                .status { color: #a6e3a1; font-size: 0.9em; }
                .footer { text-align: center; font-size: 0.8em; margin-top: 50px; color: #6c7086; }
            </style>
        </head>
        <body>
            <h1>🛡️ Dispositivos Encontrados na Rede</h1>
        """

        dispositivos_encontrados = 0

        for host in nm.all_hosts():
            dispositivos_encontrados += 1
            status = nm[host].state()
            
            # Tenta descobrir o nome do dispositivo na rede
            try:
                nome_dispositivo = socket.gethostbyaddr(host)[0]
            except:
                nome_dispositivo = "Desconhecido"

            print(f"[+] DISPOSITIVO: {host} | Nome: {nome_dispositivo} | Status: {status}")
            
            html += f"""
            <div class="card">
                <span class="ip">IP: {host}</span><br>
                <span>Nome: {nome_dispositivo}</span><br>
                <span class="status">Status: {status.upper()}</span>
            </div>
            """

        html += f"""
            <div class="footer">Total de dispositivos encontrados: {dispositivos_encontrados}</div>
        </body>
        </html>
        """

        with open("relatorio_rede.html", "w", encoding="utf-8") as f:
            f.write(html)

        print("="*50)
        print(f"[OK] Varredura concluída! {dispositivos_encontrados} dispositivos detectados.")
        print(f"[i] Relatório gerado: relatorio_rede.html")

    except Exception as e:
        print(f"[!] Erro crítico: {e}")

if __name__ == "__main__":
    # IMPORTANTE: Verifique se sua rede é 192.168.1.0 ou 192.168.0.0
    # O /24 diz para o Nmap testar todos os finais de .1 até .254
    minha_rede = "192.168.1.0/24" 
    executar_varredura_rede(minha_rede)