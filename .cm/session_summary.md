# Sentinella Security — Context Memory (.cm)

## Estado Actual (v2 Completa — 7.91 MB, ~0.8 MB Heap Go)
- **Motor:** Go 1.27.4 compilado con `-H=windowsgui` (100% silencioso en la bandeja del sistema de Windows, sin consola negra).
- **Lanzador con elevación UAC:** `Iniciar_Sentinella.bat` abre `sentinella.exe -open` como Administrador.
- **Puerto Local:** `3095` (`http://localhost:3095`).
- **Módulos implementados:**
  1. **Host Guardian (`internal/monitor/system.go`):** Procesos Win32, LOLBins, conexiones TCP (`GetExtendedTcpTable`), persistencia `HKCU/HKLM Run`.
  2. **Escáner de Red Local e IoT (`internal/network/scanner.go`):** Subred `/24` paralela, ARP, OUI fabricante, puertos riesgosos, etiquetas de dueño/usuario, alerta de intrusos.
  3. **Radar WiFi & Anti-MITM (`internal/wifi/radar.go`):** Evil Twin, redes cercanas BSSID/señal/cifrado, Deauth flood, ARP Spoofing/MITM en el router.
  4. **Escudo Anti-Ransomware (`internal/shields/ransomware.go`):** Archivos trampa canario en Escritorio, Documentos y Descargas.
  5. **Guardia USB (`internal/shields/usb.go`):** Detección en vivo de unidades extraíbles y escaneo de raíz (autorun, ejecutables, scripts).
  6. **Privacidad (`internal/shields/privacy.go`):** Vigilancia de apps activas en Cámara/Micrófono (Registry ConsentStore) + detección de *clippers* en Portapapeles.
  7. **Auditor de Integridad (`internal/shields/integrity.go`):** Archivo `hosts`, estado Windows Defender, tareas programadas no-Microsoft e interruptor de Inicio Automático con Windows.
  8. **Reputación IP / GeoIP (`internal/shields/iprep.go`):** País, ISP, Proxy/VPN y riesgo por IP externa en conexiones TCP.
  9. **IA Híbrida (`internal/ai/engine.go`):** Heurística local 24/7 + Gemini API / Ollama bajo demanda.
  10. **System Tray nativo (`internal/tray/tray.go`):** Icono de escudo junto al reloj con menú contextual (Abrir Panel, Escanear Ahora, Salir).
