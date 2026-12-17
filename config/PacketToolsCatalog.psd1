@{
    # Catalogo del modulo 'packettools': herramientas capaces de fabricar, capturar o inyectar trafico de red.
    # Casi todas son de DOBLE USO (administracion, docencia, auditoria): su presencia NO puntua como malware.
    #   ExePattern : expresion regular sobre el nombre del ejecutable, sin ruta ni extension (sin distinguir mayusculas)
    #   PyModules  : paquetes Python (carpeta en site-packages) que delatan la herramienta
    #   UserTraces : rutas relativas al perfil de usuario que la propia herramienta crea AL EJECUTARSE
    Tools = @(
        @{ Name = 'Scapy'; Category = 'Fabricacion de paquetes'; ExePattern = '^scapy3?$'; PyModules = @('scapy'); UserTraces = @('.scapy_history', '.config\scapy\history', '.config\scapy\.scapy_history', '.cache\scapy', '.config\scapy') }
        @{ Name = 'Hping'; Category = 'Fabricacion de paquetes'; ExePattern = '^hping[23]?$'; PyModules = @(); UserTraces = @() }
        @{ Name = 'Nping'; Category = 'Fabricacion de paquetes'; ExePattern = '^nping$'; PyModules = @(); UserTraces = @() }
        @{ Name = 'Nemesis'; Category = 'Fabricacion de paquetes'; ExePattern = '^nemesis$'; PyModules = @(); UserTraces = @() }
        @{ Name = 'Ostinato'; Category = 'Fabricacion de paquetes'; ExePattern = '^ostinato$'; PyModules = @(); UserTraces = @() }
        @{ Name = 'packETH'; Category = 'Fabricacion de paquetes'; ExePattern = '^packeth(cli)?$'; PyModules = @(); UserTraces = @() }
        @{ Name = 'Colasoft Packet Builder/Player'; Category = 'Fabricacion de paquetes'; ExePattern = '^(pktbuilder|pktplayer|colasoft.*)$'; PyModules = @(); UserTraces = @() }
        @{ Name = 'Tcpreplay'; Category = 'Fabricacion de paquetes'; ExePattern = '^tcp(replay(-edit)?|rewrite|prep)$'; PyModules = @(); UserTraces = @() }

        @{ Name = 'Wireshark / TShark / Dumpcap'; Category = 'Captura de trafico'; ExePattern = '^(wireshark|wireshark-gtk|tshark|dumpcap|rawshark)$'; PyModules = @('pyshark'); UserTraces = @('AppData\Roaming\Wireshark\recent', 'AppData\Roaming\Wireshark\recent_common') }
        @{ Name = 'WinDump / tcpdump'; Category = 'Captura de trafico'; ExePattern = '^(windump|tcpdump)$'; PyModules = @(); UserTraces = @() }
        @{ Name = 'RawCap'; Category = 'Captura de trafico'; ExePattern = '^rawcap$'; PyModules = @(); UserTraces = @() }
        @{ Name = 'NetworkMiner'; Category = 'Captura de trafico'; ExePattern = '^networkminer$'; PyModules = @(); UserTraces = @() }
        @{ Name = 'Microsoft Network Monitor'; Category = 'Captura de trafico'; ExePattern = '^(netmon|nmcap)$'; PyModules = @(); UserTraces = @() }
        @{ Name = 'Bibliotecas pcap de Python'; Category = 'Captura de trafico'; ExePattern = ''; PyModules = @('pcapy', 'pcap', 'pylibpcap'); UserTraces = @() }

        @{ Name = 'Nmap / Zenmap'; Category = 'Escaneo de red'; ExePattern = '^(nmap|zenmap)$'; PyModules = @('nmap'); UserTraces = @('.zenmap\recent_scans.txt') }
        @{ Name = 'Masscan'; Category = 'Escaneo de red'; ExePattern = '^masscan(32|64)?$'; PyModules = @('masscan'); UserTraces = @() }
        @{ Name = 'ZMap / ZGrab'; Category = 'Escaneo de red'; ExePattern = '^(zmap|zgrab2?)$'; PyModules = @(); UserTraces = @() }
        @{ Name = 'RustScan / Naabu'; Category = 'Escaneo de red'; ExePattern = '^(rustscan|naabu)$'; PyModules = @(); UserTraces = @() }
        @{ Name = 'Advanced IP/Port Scanner'; Category = 'Escaneo de red'; ExePattern = '^advanced_(ip|port)_scanner(_console)?$'; PyModules = @(); UserTraces = @() }
        @{ Name = 'Angry IP Scanner'; Category = 'Escaneo de red'; ExePattern = '^ipscan(-.*)?$'; PyModules = @(); UserTraces = @() }

        @{ Name = 'Ettercap'; Category = 'Intermediario (MITM) y suplantacion'; ExePattern = '^ettercap(-.*)?$'; PyModules = @(); UserTraces = @() }
        @{ Name = 'Bettercap'; Category = 'Intermediario (MITM) y suplantacion'; ExePattern = '^bettercap(_.*)?$'; PyModules = @(); UserTraces = @() }
        @{ Name = 'Suplantadores ARP'; Category = 'Intermediario (MITM) y suplantacion'; ExePattern = '^(arpspoof|netcut|winarpattacker|arp-?sk)$'; PyModules = @(); UserTraces = @() }
        @{ Name = 'Inveigh'; Category = 'Intermediario (MITM) y suplantacion'; ExePattern = '^inveigh(zero)?$'; PyModules = @(); UserTraces = @() }
        @{ Name = 'Impacket'; Category = 'Protocolos de red (SMB, Kerberos, relay)'; ExePattern = ''; PyModules = @('impacket'); UserTraces = @() }
        @{ Name = 'mitmproxy'; Category = 'Intermediario (MITM) y suplantacion'; ExePattern = '^(mitmproxy|mitmdump|mitmweb)$'; PyModules = @('mitmproxy'); UserTraces = @('.mitmproxy') }

        @{ Name = 'PyDivert / WinDivert'; Category = 'Intercepcion e inyeccion'; ExePattern = '^(windivert|clumsy)$'; PyModules = @('pydivert'); UserTraces = @() }
        @{ Name = 'Netcat / Ncat'; Category = 'Canales y tuneles'; ExePattern = '^(nc|nc64|ncat|netcat)$'; PyModules = @(); UserTraces = @() }
        @{ Name = 'Tuneles (chisel, ngrok, frp, ligolo, socat)'; Category = 'Canales y tuneles'; ExePattern = '^(chisel.*|ngrok|frpc|frps|ligolo.*|socat)$'; PyModules = @(); UserTraces = @() }
    )

    # Interpretes cuya linea de comandos se examina buscando los modulos anteriores
    InterpreterPattern = '^(python[0-9.]*|pythonw[0-9.]*|py|pyw|ipython[0-9]*|wsl|uv|uvx)$'

    # Bibliotecas que permiten capturar o inyectar tramas. Verlas cargadas identifica a quien las usa AHORA,
    # aunque el ejecutable haya sido renombrado.
    CaptureLibraryPattern = '^(wpcap|packet|npcap|windivert(32|64)?)\.dll$'

    # Controladores de captura o inyeccion (nombre de servicio)
    CaptureDriverPattern = '^(npcap(_wifi)?|npf|windivert.*|usbpcap|nm3)$'
}
