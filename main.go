package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

//go:embed embed/sing-box-ebpf-arm64
var embeddedSingBox []byte

//go:embed embed/onering-engine-arm64
var embeddedEngine []byte

type oneringOutbound struct {
	tag       string
	localPort int
	proto     string
	server    string
	port      int
	uuid      string
	password  string
	alterId   int
	security  string
	realHost  string
	bugHost   string
	network   string
	path      string
	hostHdr   string
	service   string
	mode      string
}

func createMemFD(name string, data []byte) (*os.File, error) {
	namePtr, err := syscall.BytePtrFromString(name)
	if err != nil {
		return nil, err
	}
	fd, _, errno := syscall.Syscall(279, uintptr(unsafe.Pointer(namePtr)), 0, 0)
	if errno != 0 {
		return nil, errno
	}
	f := os.NewFile(fd, name)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func main() {
	_ = os.Setenv("GOMEMLIMIT", "28MiB")
	_ = os.Setenv("GOGC", "30")

	isCheck := false
	for _, a := range os.Args[1:] {
		if a == "check" {
			isCheck = true
			break
		}
	}

	sbFile, err := createMemFD("sing-box-ebpf", embeddedSingBox)
	if err != nil {
		os.Exit(1)
	}

	args := append([]string{}, os.Args[1:]...)
	cfgIdx := -1
	for i := 0; i < len(args); i++ {
		if (args[i] == "-c" || args[i] == "--config") && i+1 < len(args) {
			cfgIdx = i + 1
			break
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var engCmd *exec.Cmd
	var engFile *os.File

	if cfgIdx != -1 {
		origCfgPath := args[cfgIdx]
		if rawJSON, err := os.ReadFile(origCfgPath); err == nil {
			patchedJSON, nodes := buildStandaloneSingBoxJSON(rawJSON)
			pid := os.Getpid()
			patchedCfgPath := fmt.Sprintf("/tmp/.sb-cfg-%d.json", pid)
			_ = os.WriteFile(patchedCfgPath, patchedJSON, 0600)
			defer os.Remove(patchedCfgPath)
			args[cfgIdx] = patchedCfgPath

			if len(nodes) > 0 && !isCheck {
				engCfgPath := fmt.Sprintf("/tmp/.sb-eng-%d.json", pid)
				_ = os.WriteFile(engCfgPath, buildEngineJSON(nodes), 0600)
				defer os.Remove(engCfgPath)

				engFile, err = createMemFD("onering-eng", embeddedEngine)
				if err == nil {
					engCmd = exec.CommandContext(ctx, "/proc/self/fd/3", "run", "-c", engCfgPath)
					engCmd.ExtraFiles = []*os.File{engFile}
					engCmd.Env = append(os.Environ(), "GOMEMLIMIT=32MiB", "GOGC=30")
					engCmd.Stdout = os.Stdout
					engCmd.Stderr = os.Stderr
					_ = engCmd.Start()
					_ = engFile.Close()
					time.Sleep(250 * time.Millisecond)
				}
				go func(p string) {
					time.Sleep(3 * time.Second)
					_ = os.Remove(p)
				}(engCfgPath)
			}

			go func(p string) {
				time.Sleep(3 * time.Second)
				_ = os.Remove(p)
			}(patchedCfgPath)
		}
	}

	cmd := exec.Command("/proc/self/fd/3", args...)
	cmd.ExtraFiles = []*os.File{sbFile}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	signal.Ignore(syscall.SIGHUP)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		cancel()
		if engCmd != nil && engCmd.Process != nil {
			_ = engCmd.Process.Signal(sig)
		}
		if cmd.Process != nil {
			_ = cmd.Process.Signal(sig)
		}
	}()

	if err := cmd.Start(); err != nil {
		_ = sbFile.Close()
		os.Exit(1)
	}
	_ = sbFile.Close()

	err = cmd.Wait()
	if engCmd != nil && engCmd.Process != nil {
		_ = engCmd.Process.Kill()
	}
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		os.Exit(1)
	}
}

func resolveDirectIPv4(host string) string {
	if ip := net.ParseIP(host); ip != nil {
		return host
	}
	d := &net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, 666)
			})
		},
	}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return d.DialContext(ctx, "udp", "1.1.1.1:53")
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if ips, err := r.LookupIP(ctx, "ip4", host); err == nil && len(ips) > 0 {
		return ips[0].String()
	}
	return host
}

func strVal(m map[string]interface{}, k string) string {
	if v, ok := m[k].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func intVal(m map[string]interface{}, k string) int {
	if v, ok := m[k].(float64); ok {
		return int(v)
	}
	return 0
}

func buildStandaloneSingBoxJSON(raw []byte) ([]byte, []oneringOutbound) {
	var cfg map[string]interface{}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return raw, nil
	}

	if inbs, ok := cfg["inbounds"].([]interface{}); ok {
		for _, item := range inbs {
			if m, ok := item.(map[string]interface{}); ok && strVal(m, "type") == "ebpf" {
				m["local"] = map[string]interface{}{
					"enabled": false,
				}
			}
		}
	}

	var nodes []oneringOutbound
	basePort := 19101

	if outs, ok := cfg["outbounds"].([]interface{}); ok {
		for i, item := range outs {
			m, ok := item.(map[string]interface{})
			if !ok {
				continue
			}
			tlsMap, _ := m["tls"].(map[string]interface{})
			sni := strVal(tlsMap, "server_name")
			if !strings.HasPrefix(strings.ToLower(sni), "onering:") {
				continue
			}
			cleanSNI := regexp.MustCompile(`(?i):desync$`).ReplaceAllString(sni, "")
			parts := strings.Split(cleanSNI, ":")
			realHost, bugHost := "", ""
			if len(parts) >= 3 {
				realHost = parts[1]
				bugHost = parts[2]
			}
			srv := strVal(m, "server")
			if srv == "" {
				srv = bugHost
			}
			srv = resolveDirectIPv4(srv)

			prt := intVal(m, "server_port")
			if prt == 0 {
				prt = 443
			}
			proto := strings.ToLower(strVal(m, "type"))
			if proto == "" {
				proto = "vless"
			}

			netw := "ws"
			path := "/"
			hostHdr := realHost
			svc := ""
			mode := "auto"

			if tr, ok := m["transport"].(map[string]interface{}); ok {
				if t := strings.ToLower(strVal(tr, "type")); t != "" {
					netw = t
				}
				if p := strVal(tr, "path"); p != "" {
					path = p
				}
				if h := strVal(tr, "host"); h != "" {
					hostHdr = h
				} else if hdrs, ok := tr["headers"].(map[string]interface{}); ok {
					if hh := strVal(hdrs, "Host"); hh != "" {
						hostHdr = hh
					}
				}
				if s := strVal(tr, "service_name"); s != "" {
					svc = s
				}
				if md := strVal(tr, "mode"); md != "" {
					mode = md
				}
			}

			sec := strVal(m, "security")
			if sec == "" {
				sec = "auto"
			}

			lp := basePort
			basePort++
			tag := strVal(m, "tag")
			nodes = append(nodes, oneringOutbound{
				tag:       fmt.Sprintf("out-%d", lp),
				localPort: lp,
				proto:     proto,
				server:    srv,
				port:      prt,
				uuid:      strVal(m, "uuid"),
				password:  strVal(m, "password"),
				alterId:   intVal(m, "alter_id"),
				security:  sec,
				realHost:  realHost,
				bugHost:   bugHost,
				network:   netw,
				path:      path,
				hostHdr:   hostHdr,
				service:   svc,
				mode:      mode,
			})

			outs[i] = map[string]interface{}{
				"type":        "socks",
				"tag":         tag,
				"server":      "127.0.0.1",
				"server_port": lp,
				"version":     "5",
			}
		}
	}

	outBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return raw, nodes
	}
	return outBytes, nodes
}
