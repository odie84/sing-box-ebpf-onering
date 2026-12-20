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

	var xrayInbounds []interface{}
	var xrayOutbounds []interface{}
	var xrayRules []interface{}
	var newOuts []interface{}
	basePort := 10810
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
			localPort := basePort + len(xrayOutbounds)
			inTag := fmt.Sprintf("in-%d", localPort)
			outTag := fmt.Sprintf("out-%d", localPort)

			xrayInbounds = append(xrayInbounds, map[string]interface{}{
				"tag":      inTag,
				"listen":   "127.0.0.1",
				"port":     localPort,
				"protocol": "socks",
				"settings": map[string]interface{}{
					"auth": "noauth",
					"udp":  true,
					"ip":   "127.0.0.1",
				},
			})

			fp := "chrome"
			if utls, ok := tlsMap["utls"].(map[string]interface{}); ok {
				if f, ok := utls["fingerprint"].(string); ok && f != "" {
					fp = f
				}
			}
			tlsSettings := map[string]interface{}{
				"serverName":  sni,
				"fingerprint": fp,
			}
			if alpn, ok := tlsMap["alpn"]; ok {
				tlsSettings["alpn"] = alpn
			}

			stream := map[string]interface{}{
				"sockopt":     map[string]interface{}{"mark": 666},
				"security":    "tls",
				"tlsSettings": tlsSettings,
			}

			if tr, ok := ob["transport"].(map[string]interface{}); ok {
				tType, _ := tr["type"].(string)
				stream["network"] = tType
				switch tType {
				case "ws":
					ws := map[string]interface{}{}
					if p, ok := tr["path"]; ok {
						ws["path"] = p
					}
					if h, ok := tr["headers"].(map[string]interface{}); ok {
						ws["headers"] = h
						if host, ok := h["Host"]; ok {
							ws["host"] = host
						}
					}
					stream["wsSettings"] = ws
				case "httpupgrade":
					hu := map[string]interface{}{}
					if p, ok := tr["path"]; ok {
						hu["path"] = p
					}
					if h, ok := tr["headers"].(map[string]interface{}); ok {
						if host, ok := h["Host"]; ok {
							hu["host"] = host
						}
					}
					stream["httpupgradeSettings"] = hu
				case "grpc":
					gr := map[string]interface{}{}
					if sn, ok := tr["service_name"]; ok {
						gr["serviceName"] = sn
					}
					stream["grpcSettings"] = gr
				case "xhttp", "splithttp":
					stream["network"] = "xhttp"
					xh := map[string]interface{}{}
					if p, ok := tr["path"]; ok {
						xh["path"] = p
					}
					if h, ok := tr["host"]; ok {
						xh["host"] = h
					}
					if m, ok := tr["mode"]; ok {
						xh["mode"] = m
					}
					stream["xhttpSettings"] = xh
				}
			} else {
				stream["network"] = "tcp"
			}

			obType, _ := ob["type"].(string)
			switch obType {
			case "vless":
				user := map[string]interface{}{
					"id":         ob["uuid"],
					"encryption": "none",
				}
				if fl, ok := ob["flow"].(string); ok && fl != "" {
					user["flow"] = fl
				}
				xrayOutbounds = append(xrayOutbounds, map[string]interface{}{
					"tag":      outTag,
					"protocol": "vless",
					"settings": map[string]interface{}{
						"vnext": []interface{}{
							map[string]interface{}{
								"address": ob["server"],
								"port":    ob["server_port"],
								"users":   []interface{}{user},
							},
						},
					},
					"streamSettings": stream,
				})
			case "vmess":
				xrayOutbounds = append(xrayOutbounds, map[string]interface{}{
					"tag":      outTag,
					"protocol": "vmess",
					"settings": map[string]interface{}{
						"vnext": []interface{}{
							map[string]interface{}{
								"address": ob["server"],
								"port":    ob["server_port"],
								"users": []interface{}{
									map[string]interface{}{
										"id":       ob["uuid"],
										"security": "auto",
									},
								},
							},
						},
					},
					"streamSettings": stream,
				})
			case "trojan":
				xrayOutbounds = append(xrayOutbounds, map[string]interface{}{
					"tag":      outTag,
					"protocol": "trojan",
					"settings": map[string]interface{}{
						"servers": []interface{}{
							map[string]interface{}{
								"address":  ob["server"],
								"port":     ob["server_port"],
								"password": ob["password"],
							},
						},
					},
					"streamSettings": stream,
				})
			}

			xrayRules = append(xrayRules, map[string]interface{}{
				"type":        "field",
				"inboundTag":  []string{inTag},
				"outboundTag": outTag,
			})

			tag, _ := ob["tag"].(string)
			newOuts = append(newOuts, map[string]interface{}{
				"type":           "socks",
				"tag":            tag,
				"server":         "127.0.0.1",
				"server_port":    localPort,
				"version":        "5",
				"bind_interface": "lo",
				"routing_mark":   666,
			})
		} else {
			newOuts = append(newOuts, ob)
		}
	}

	if !hasOneRing || len(xrayOutbounds) == 0 {
		return raw, nil, false
	}

	cfg["outbounds"] = newOuts
	sbJSON, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return raw, nil, false
	}

	xrayOutbounds = append(xrayOutbounds, map[string]interface{}{
		"tag":            "direct",
		"protocol":       "freedom",
		"streamSettings": map[string]interface{}{"sockopt": map[string]interface{}{"mark": 666}},
	})
	xrayRules = append([]interface{}{
		map[string]interface{}{
			"type":        "field",
			"inboundTag":  []string{"dns-module"},
			"outboundTag": "direct",
		},
	}, xrayRules...)

	xrayCfg := map[string]interface{}{
		"log": map[string]interface{}{"loglevel": "warning"},
		"dns": map[string]interface{}{
			"tag": "dns-module",
			"servers": []interface{}{
				"223.5.5.5",
				"8.8.8.8",
			},
		},
		"inbounds":  xrayInbounds,
		"outbounds": xrayOutbounds,
		"routing": map[string]interface{}{
			"domainStrategy": "AsIs",
			"rules":          xrayRules,
		},
	}
	orJSON, err := json.MarshalIndent(xrayCfg, "", "  ")
	if err != nil {
		return raw, nil, false
	}

	return sbJSON, orJSON, true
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
			sbJSON, orJSON, hasOR := rewriteOneRingConfig(raw)
			if hasOR {
				patchedSB := fmt.Sprintf("/tmp/.sb-cfg-%d.json", pid)
				_ = os.WriteFile(patchedSB, sbJSON, 0600)
				defer os.Remove(patchedSB)
				args[cfgIdx] = patchedSB

				if isRun {
					patchedOR := fmt.Sprintf("/tmp/.sb-or-%d.json", pid)
					_ = os.WriteFile(patchedOR, orJSON, 0600)
					defer os.Remove(patchedOR)

					if orFile, err := createMemFD("onering-engine", embeddedOneRing); err == nil {
						orCmd = exec.CommandContext(ctx, "/proc/self/fd/3", "run", "-c", patchedOR)
						orCmd.ExtraFiles = []*os.File{orFile}
						orCmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
						orCmd.Stdout = os.Stdout
						orCmd.Stderr = os.Stderr
						_ = orCmd.Start()
						_ = orFile.Close()
						waitPortReady("127.0.0.1:10810", 5*time.Second)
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
