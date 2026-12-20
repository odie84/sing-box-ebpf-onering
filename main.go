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
	"strings"
	"syscall"
	"time"
	"unsafe"
)

//go:embed embed/sing-box-ebpf-arm64
var embeddedSingBox []byte

//go:embed embed/onering-engine-arm64
var embeddedOneRing []byte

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

func dropPageCache() {
	syscall.Sync()
	_ = os.WriteFile("/proc/sys/vm/drop_caches", []byte("3\n"), 0644)
}

func waitPortReady(addr string, maxWait time.Duration) {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func rewriteOneRingConfig(raw []byte) ([]byte, []byte, bool) {
	if !strings.Contains(string(raw), "onering:") {
		return raw, nil, false
	}

	var cfg map[string]interface{}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return raw, nil, false
	}

	outs, ok := cfg["outbounds"].([]interface{})
	if !ok {
		return raw, nil, false
	}

	var orProxies []map[string]interface{}
	var newOuts []interface{}
	hasOneRing := false

	for _, item := range outs {
		ob, ok := item.(map[string]interface{})
		if !ok {
			newOuts = append(newOuts, item)
			continue
		}
		tlsMap, hasTLS := ob["tls"].(map[string]interface{})
		sni, _ := tlsMap["server_name"].(string)
		if hasTLS && strings.HasPrefix(sni, "onering:") {
			hasOneRing = true
			tag, _ := ob["tag"].(string)
			if tag == "" {
				tag = fmt.Sprintf("or-%d", len(orProxies))
			}

			orOb := map[string]interface{}{
				"name":   tag,
				"type":   ob["type"],
				"server": ob["server"],
				"port":   ob["server_port"],
				"tls":    true,
				"sni":    sni,
			}
			if u, ok := ob["uuid"]; ok {
				orOb["uuid"] = u
			}
			if p, ok := ob["password"]; ok {
				orOb["password"] = p
			}
			if c, ok := ob["cipher"]; ok {
				orOb["cipher"] = c
			}
			if utls, ok := tlsMap["utls"].(map[string]interface{}); ok {
				if fp, ok := utls["fingerprint"]; ok {
					orOb["client-fingerprint"] = fp
				}
			}
			if tr, ok := ob["transport"].(map[string]interface{}); ok {
				tType, _ := tr["type"].(string)
				orOb["network"] = tType
				if tType == "ws" {
					wsOpts := map[string]interface{}{}
					if path, ok := tr["path"]; ok {
						wsOpts["path"] = path
					}
					if hdrs, ok := tr["headers"]; ok {
						wsOpts["headers"] = hdrs
					}
					orOb["ws-opts"] = wsOpts
				} else if tType == "grpc" {
					grpcOpts := map[string]interface{}{}
					if sn, ok := tr["service_name"]; ok {
						grpcOpts["grpc-service-name"] = sn
					}
					orOb["grpc-opts"] = grpcOpts
				}
			}
			orProxies = append(orProxies, orOb)

			socksOut := map[string]interface{}{
				"type":        "socks",
				"tag":         tag,
				"server":      "127.0.0.1",
				"server_port": 10809,
				"version":     "5",
			}
			newOuts = append(newOuts, socksOut)
		} else {
			newOuts = append(newOuts, ob)
		}
	}

	if !hasOneRing {
		return raw, nil, false
	}

	cfg["outbounds"] = newOuts
	sbJSON, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return raw, nil, false
	}

	var yamlLines []string
	yamlLines = append(yamlLines, "mixed-port: 10809")
	yamlLines = append(yamlLines, "bind-address: 127.0.0.1")
	yamlLines = append(yamlLines, "mode: global")
	yamlLines = append(yamlLines, "log-level: warning")
	yamlLines = append(yamlLines, "ipv6: false")
	yamlLines = append(yamlLines, "proxies:")

	var proxyNames []string
	for _, p := range orProxies {
		pBytes, _ := json.Marshal(p)
		yamlLines = append(yamlLines, "  - "+string(pBytes))
		if n, ok := p["name"].(string); ok {
			proxyNames = append(proxyNames, n)
		}
	}

	yamlLines = append(yamlLines, "proxy-groups:")
	grp := map[string]interface{}{
		"name":    "GLOBAL",
		"type":    "select",
		"proxies": proxyNames,
	}
	gBytes, _ := json.Marshal(grp)
	yamlLines = append(yamlLines, "  - "+string(gBytes))

	return sbJSON, []byte(strings.Join(yamlLines, "\n") + "\n"), true
}

func main() {
	_ = os.Setenv("GOMEMLIMIT", "48MiB")
	_ = os.Setenv("GOGC", "30")

	args := append([]string{}, os.Args[1:]...)
	isRun := false
	cfgIdx := -1
	for i := 0; i < len(args); i++ {
		if args[i] == "run" {
			isRun = true
		}
		if (args[i] == "-c" || args[i] == "--config") && i+1 < len(args) {
			cfgIdx = i + 1
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var orCmd *exec.Cmd
	pid := os.Getpid()

	if cfgIdx != -1 {
		if raw, err := os.ReadFile(args[cfgIdx]); err == nil {
			sbJSON, orYAML, hasOR := rewriteOneRingConfig(raw)
			if hasOR {
				patchedSB := fmt.Sprintf("/tmp/.sb-cfg-%d.json", pid)
				_ = os.WriteFile(patchedSB, sbJSON, 0600)
				defer os.Remove(patchedSB)
				args[cfgIdx] = patchedSB

				if isRun {
					patchedOR := fmt.Sprintf("/tmp/.sb-or-%d.yaml", pid)
					_ = os.WriteFile(patchedOR, orYAML, 0600)
					defer os.Remove(patchedOR)

					if orFile, err := createMemFD("onering-engine", embeddedOneRing); err == nil {
						orCmd = exec.CommandContext(ctx, "/proc/self/fd/3", "-f", patchedOR)
						orCmd.ExtraFiles = []*os.File{orFile}
						orCmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
						orCmd.Stdout = os.Stdout
						orCmd.Stderr = os.Stderr
						_ = orCmd.Start()
						_ = orFile.Close()
						waitPortReady("127.0.0.1:10809", 5*time.Second)
					}
				}
			}
		}
	}

	sbFile, err := createMemFD("sing-box-ebpf", embeddedSingBox)
	if err != nil {
		os.Exit(1)
	}

	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", args...)
	cmd.ExtraFiles = []*os.File{sbFile}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	if err := cmd.Start(); err != nil {
		_ = sbFile.Close()
		os.Exit(1)
	}
	_ = sbFile.Close()
	go func() {
		time.Sleep(2 * time.Second)
		dropPageCache()
	}()

	signal.Ignore(syscall.SIGHUP)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		cancel()
		if orCmd != nil && orCmd.Process != nil {
			_ = orCmd.Process.Signal(sig)
		}
		if cmd.Process != nil {
			_ = cmd.Process.Signal(sig)
		}
	}()

	err = cmd.Wait()
	if orCmd != nil && orCmd.Process != nil {
		_ = orCmd.Process.Kill()
	}
	dropPageCache()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		os.Exit(1)
	}
}
