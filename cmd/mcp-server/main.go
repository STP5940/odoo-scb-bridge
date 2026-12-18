package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"odoo-scb-bridge/internal/appversion"
	"odoo-scb-bridge/internal/mcpserver"

	"github.com/kardianos/service"
)

type mcpProgram struct {
	cfg    mcpserver.Config
	server *mcpserver.Server
	exit   chan struct{}
}

func (p *mcpProgram) Start(_ service.Service) error {
	srv, err := mcpserver.New(p.cfg)
	if err != nil {
		return err
	}
	p.server = srv
	p.exit = make(chan struct{})
	go func() {
		if err := p.server.Start(); err != nil {
			log.Printf("[MCP] Server stopped: %v", err)
		}
		close(p.exit)
	}()
	return nil
}

func (p *mcpProgram) Stop(_ service.Service) error {
	if p.server != nil {
		_ = p.server.Stop()
	}
	if p.exit != nil {
		<-p.exit
	}
	return nil
}

func defaultTokenPath() string {
	if runtime.GOOS == "windows" {
		if pd := os.Getenv("ProgramData"); pd != "" {
			return filepath.Join(pd, "OdooSCBBridge", "mcp-token.key")
		}
		return `C:\ProgramData\OdooSCBBridge\mcp-token.key`
	}
	return "/etc/odoo-scb-bridge/mcp-token.key"
}

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:9528", "Address to bind (use 127.0.0.1:9528 or your Tailscale 100.x.y.z:9528 IP)")
	bridgeAPI := flag.String("bridge-api", "http://127.0.0.1:9527", "Local Odoo SCB Bridge API base URL (loopback only)")
	tokenFile := flag.String("token-file", defaultTokenPath(), "Path to 256-bit Bearer token file (0600)")
	allowedCIDRs := flag.String("allowed-cidrs", mcpserver.DefaultAllowedCIDR, "Comma-separated allowed client CIDRs (default: loopback + Tailscale)")
	allowActions := flag.Bool("allow-actions", false, "Enable action tools (trigger jobs, unblock IPs). Default false = strict Read-Only")
	allowWildcard := flag.Bool("allow-wildcard", false, "Allow binding 0.0.0.0 (NOT recommended; prefer Tailscale IP)")
	flag.Parse()

	subcmd := ""
	if flag.NArg() > 0 {
		subcmd = strings.ToLower(flag.Arg(0))
	}

	if subcmd == "init-token" {
		tok, created, err := mcpserver.EnsureTokenFile(*tokenFile)
		if err != nil {
			log.Fatalf("Failed to initialize MCP token: %v", err)
		}
		if created {
			fmt.Printf("Generated new 256-bit MCP Bearer token at: %s\n", *tokenFile)
		} else {
			fmt.Printf("Existing MCP Bearer token found at: %s\n", *tokenFile)
		}
		fmt.Printf("\nBearer Token:\n  %s\n\n", tok)
		fmt.Printf("Example MCP client config (replace <TAILSCALE_IP> with your Server's Tailscale IP):\n")
		fmt.Printf("{\n  \"mcpServers\": {\n    \"odoo-scb-bridge\": {\n      \"url\": \"http://<TAILSCALE_IP>:9528/mcp\",\n      \"headers\": {\n        \"Authorization\": \"Bearer %s\"\n      }\n    }\n  }\n}\n", tok)
		return
	}

	// Build service arguments so 'install' persists the exact security flags
	var svcArgs []string
	svcArgs = append(svcArgs, "--listen="+*listenAddr)
	svcArgs = append(svcArgs, "--bridge-api="+*bridgeAPI)
	svcArgs = append(svcArgs, "--token-file="+*tokenFile)
	svcArgs = append(svcArgs, "--allowed-cidrs="+*allowedCIDRs)
	if *allowActions {
		svcArgs = append(svcArgs, "--allow-actions=true")
	}
	if *allowWildcard {
		svcArgs = append(svcArgs, "--allow-wildcard=true")
	}

	var token string
	if subcmd == "" || subcmd == "run" {
		data, err := os.ReadFile(*tokenFile)
		if err != nil {
			log.Fatalf("Cannot read MCP token file %s (run 'bridge_mcp.exe init-token' first): %v", *tokenFile, err)
		}
		token = strings.TrimSpace(string(data))
	}

	prg := &mcpProgram{
		cfg: mcpserver.Config{
			ListenAddr:    *listenAddr,
			BridgeAPIBase: *bridgeAPI,
			BearerToken:   token,
			AllowedCIDRs:  strings.Split(*allowedCIDRs, ","),
			AllowActions:  *allowActions,
			AllowWildcard: *allowWildcard,
			Version:       appversion.Current,
		},
	}

	svcConfig := &service.Config{
		Name:        "OdooSCBBridgeMCP",
		DisplayName: "Odoo SCB Bridge MCP Server",
		Description: "Security-hardened Remote MCP server for monitoring and assisting with Odoo SCB Bridge over Tailscale.",
		Arguments:   svcArgs,
		Option: service.KeyValue{
			"StartType": "automatic",
		},
	}

	s, err := service.New(prg, svcConfig)
	if err != nil {
		log.Fatalf("Service init error: %v", err)
	}

	switch subcmd {
	case "install":
		if _, _, err := mcpserver.EnsureTokenFile(*tokenFile); err != nil {
			log.Fatalf("Failed to ensure token file before install: %v", err)
		}
		if err := s.Install(); err != nil {
			log.Fatalf("Failed to install MCP service: %v", err)
		}
		log.Println("OdooSCBBridgeMCP service installed successfully")
		return
	case "uninstall":
		if err := s.Uninstall(); err != nil {
			log.Fatalf("Failed to uninstall MCP service: %v", err)
		}
		log.Println("OdooSCBBridgeMCP service uninstalled successfully")
		return
	case "start":
		if err := s.Start(); err != nil {
			log.Fatalf("Failed to start MCP service: %v", err)
		}
		log.Println("OdooSCBBridgeMCP service started successfully")
		return
	case "stop":
		if err := s.Stop(); err != nil {
			log.Fatalf("Failed to stop MCP service: %v", err)
		}
		log.Println("OdooSCBBridgeMCP service stopped successfully")
		return
	}

	if err := s.Run(); err != nil {
		log.Fatalf("MCP service run error: %v", err)
	}
}
