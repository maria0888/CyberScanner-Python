# -*- coding: utf-8 -*-
"""CyberScanner: auditoria de rede com Nmap e relatório HTML.

Uso:
    python scanner_v2.py 192.168.0.0/24                 # descoberta de dispositivos
    python scanner_v2.py 192.168.0.10 --ports 1-1024    # portas e serviços de um alvo
    python scanner_v2.py 192.168.0.0/24 --saida relatorios/rede.html

Use apenas em redes próprias ou com autorização.
"""
from __future__ import annotations

import argparse
import html
import ipaddress
import os
import shutil
import socket
from datetime import datetime
from pathlib import Path

import nmap

WINDOWS_NMAP = r"C:\Program Files (x86)\Nmap\nmap.exe"


def find_nmap() -> tuple[str, ...]:
    found = shutil.which("nmap") or (WINDOWS_NMAP if os.path.exists(WINDOWS_NMAP) else None)
    if not found:
        raise SystemExit("Nmap não encontrado. Instale em https://nmap.org/download.html")
    return (found,)


def validate_target(target: str) -> str:
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        raise SystemExit(f"Alvo inválido: {target}")
    if net.num_addresses > 4096:
        raise SystemExit("Faixa grande demais (máximo /20). Divida a varredura.")
    return str(net) if net.num_addresses > 1 else str(net.network_address)


def hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return "-"


def scan(target: str, ports: str | None) -> list[dict]:
    nm = nmap.PortScanner(nmap_search_path=find_nmap())
    args = f"-sV -p {ports}" if ports else "-sn"
    nm.scan(hosts=target, arguments=args)
    results = []
    for host in sorted(nm.all_hosts(), key=lambda h: ipaddress.ip_address(h)):
        services = []
        for proto in nm[host].all_protocols():
            for port, info in sorted(nm[host][proto].items()):
                services.append({"port": port, "proto": proto, "state": info.get("state", ""),
                                 "service": info.get("name", ""),
                                 "version": " ".join(filter(None, [info.get("product"), info.get("version")]))})
        results.append({"ip": host, "hostname": hostname(host), "state": nm[host].state(), "services": services})
    return results


def render_html(target: str, results: list[dict], when: datetime) -> str:
    esc = html.escape
    cards = []
    for h in results:
        rows = "".join(f"<tr><td>{s['port']}/{esc(s['proto'])}</td><td>{esc(s['state'])}</td>"
                       f"<td>{esc(s['service'])}</td><td>{esc(s['version'])}</td></tr>" for s in h["services"])
        table = (f"<table><tr><th>Porta</th><th>Estado</th><th>Serviço</th><th>Versão</th></tr>{rows}</table>"
                 if rows else "")
        cards.append(f'<div class="card"><span class="ip">{esc(h["ip"])}</span> · {esc(h["hostname"])} · '
                     f'<span class="up">{esc(h["state"].upper())}</span>{table}</div>')
    return f"""<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><title>Auditoria de rede</title>
<style>body{{font-family:sans-serif;background:#1e1e2e;color:#cdd6f4;padding:24px}}h1{{color:#89b4fa}}
.card{{background:#313244;border-radius:10px;padding:16px;margin-bottom:12px;border-left:5px solid #89b4fa}}
.ip{{font-weight:bold;color:#fab387}}.up{{color:#a6e3a1}}table{{width:100%;margin-top:10px;border-collapse:collapse}}
td,th{{text-align:left;padding:4px 8px;border-bottom:1px solid #45475a}}footer{{margin-top:30px;color:#6c7086}}</style></head>
<body><h1>Auditoria de rede: {esc(target)}</h1><p>{when:%d/%m/%Y %H:%M} · {len(results)} dispositivo(s) ativo(s)</p>
{"".join(cards)}<footer>Gerado por CyberScanner</footer></body></html>"""


def main() -> None:
    ap = argparse.ArgumentParser(description="Auditoria de rede com Nmap")
    ap.add_argument("alvo", help="IP ou faixa CIDR, ex.: 192.168.0.0/24")
    ap.add_argument("--ports", help="portas para varrer serviços, ex.: 1-1024 ou 22,80,443")
    ap.add_argument("--saida", default="relatorios/relatorio.html")
    args = ap.parse_args()

    target = validate_target(args.alvo)
    print(f"[*] Varrendo {target} ...")
    results = scan(target, args.ports)
    for h in results:
        print(f"[+] {h['ip']:<15} {h['hostname']:<30} {len(h['services'])} serviço(s)")
    out = Path(args.saida)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_html(target, results, datetime.now()), encoding="utf-8")
    print(f"[ok] {len(results)} dispositivo(s). Relatório: {out}")


if __name__ == "__main__":
    main()
