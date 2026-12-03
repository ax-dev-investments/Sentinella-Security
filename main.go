package main

import (
	"embed"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"

	"sentinella/internal/config"
	"sentinella/internal/models"
	"sentinella/internal/monitor"
	"sentinella/internal/network"
	"sentinella/internal/response"
	"sentinella/internal/server"
	"sentinella/internal/shields"
	"sentinella/internal/soc"
	"sentinella/internal/tray"
	"sentinella/internal/wifi"
)

//go:embed web/*
var webFS embed.FS

func main() {
	openBrowser := flag.Bool("open", false, "Abrir el panel web automáticamente al iniciar")
	noTray := flag.Bool("notray", false, "Ejecutar sin icono en la bandeja del sistema")
	portOverride := flag.Int("port", 0, "Puerto HTTP del panel (por defecto 3095)")
	flag.Parse()

	exePath, _ := os.Executable()
	baseDir := filepath.Dir(exePath)
	if _, err := os.Stat(filepath.Join(baseDir, "go.mod")); err != nil {
		if cwd, err := os.Getwd(); err == nil {
			baseDir = cwd
		}
	}
	dataDir := filepath.Join(baseDir, "data")

	cfg, err := config.Load(dataDir)
	if err != nil {
		log.Fatalf("Error cargando configuración: %v", err)
	}
	if *portOverride > 0 {
		cfg.Port = *portOverride
	}

	if err := response.Init(dataDir); err != nil {
		log.Fatalf("Error inicializando cuarentena: %v", err)
	}

	var srv *server.Server
	council := soc.NewCouncil(func(a models.Alert) {
		log.Printf("[SOC ESCALADO %s] %s — %s", a.Severity, a.Title, a.Description)
		if srv != nil {
			srv.AddAlert(a)
		}
	})

	// All raw suspicions go to the 3-agent SOC Council first for investigation & consensus
	suspicionHandler := func(a models.Alert) {
		log.Printf("[SOSPECHA -> SOC] %s", a.Title)
		council.Submit(a)
	}

	sysMon := monitor.NewSystemMonitor(suspicionHandler)
	netScan := network.NewScanner(dataDir, suspicionHandler)
	wifiRadar := wifi.NewRadar(suspicionHandler)
	ransom := shields.NewRansomwareShield(suspicionHandler)
	usbGuard := shields.NewUSBGuard(suspicionHandler)
	privacyGuard := shields.NewPrivacyGuard(suspicionHandler)
	integrityAud := shields.NewIntegrityAuditor(suspicionHandler)

	srv = server.New(sysMon, netScan, wifiRadar, ransom, usbGuard, privacyGuard, integrityAud, council, webFS)

	sysMon.Start()
	netScan.Start(cfg.AutoScanIntervalMin)
	wifiRadar.Start()
	ransom.Start()
	usbGuard.Start()
	privacyGuard.Start()
	integrityAud.Start()

	addr := fmt.Sprintf("127.0.0.1:%d", cfg.Port)
	url := fmt.Sprintf("http://localhost:%d", cfg.Port)

	openURL := func() {
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	}

	shutdown := func() {
		sysMon.Stop()
		netScan.Stop()
		wifiRadar.Stop()
		ransom.Stop()
		usbGuard.Stop()
		privacyGuard.Stop()
		integrityAud.Stop()
		os.Exit(0)
	}

	go func() {
		if err := http.ListenAndServe(addr, srv.Handler()); err != nil {
			log.Fatalf("Error iniciando servidor HTTP en %s: %v", addr, err)
		}
	}()

	if *openBrowser {
		openURL()
	}

	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh
		shutdown()
	}()

	if *noTray {
		fmt.Printf("Sentinella Security activo en %s (modo consola)\n", url)
		select {}
	}

	// Native Windows System Tray icon (runs silently next to the clock)
	tray.Run("Sentinella Security — Protección Activa", tray.Callbacks{
		OnOpen: openURL,
		OnScan: func() {
			go netScan.ScanNow()
			go wifiRadar.ScanNow()
			response.SendToast("Sentinella Security", "Escaneo rápido de Red Local y WiFi iniciado")
		},
		OnExit: shutdown,
	})
}
