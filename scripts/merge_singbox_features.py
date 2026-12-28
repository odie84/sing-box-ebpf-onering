import glob, os, pathlib, re, shutil

sb = pathlib.Path("sb-upstream")
lx = pathlib.Path("lx-src")
or_repo = pathlib.Path("onering-kit")

GH_SB = "github.com" + "/sagernet/sing-box"
GH_SG = "github.com" + "/sagernet/sing"

# 1. Preserve native CHIZI-0618/sing-box protocol/ebpf
if (sb / "protocol" / "ebpf").exists():
    print("Native CHIZI-0618 protocol/ebpf detected, keeping intact.")

# 2. Inject XHTTP + 4 helper packages dari Leadaxe/sing-box-lx
(sb / "transport" / "v2rayxhttp").mkdir(parents=True, exist_ok=True)
shutil.copytree(lx / "transport" / "v2rayxhttp", sb / "transport" / "v2rayxhttp", dirs_exist_ok=True)

for helper in ["badh2", "lxdatagram", "lxsniffguard", "lxtrace"]:
    src_h = lx / "common" / helper
    if src_h.exists():
        shutil.copytree(src_h, sb / "common" / helper, dirs_exist_ok=True)
        print(f"Copied Leadaxe helper: common/{helper}")

for f in glob.glob(str(lx / "adapter" / "*lx*.go")):
    if os.path.basename(f) != "actual_outbound_lx.go":
        shutil.copy2(f, sb / "adapter")

for f in glob.glob(str(lx / "common" / "dialer" / "*lx*.go")):
    if os.path.basename(f) != "conntest_lx.go":
        shutil.copy2(f, sb / "common" / "dialer")

# Daftarkan V2RayTransportTypeXHTTP
c_v2 = sb / "constant" / "v2ray.go"
t = c_v2.read_text()
if "V2RayTransportTypeXHTTP" not in t:
    t = re.sub(
        r'(V2RayTransportTypeHTTPUpgrade\s*=\s*"httpupgrade")',
        r'\1\n\tV2RayTransportTypeXHTTP       = "xhttp"',
        t,
        count=1,
    )
    c_v2.write_text(t)

# Salin option transport & xhttp/sniff_guard dari Leadaxe
shutil.copy2(lx / "option" / "v2ray_transport.go", sb / "option" / "v2ray_transport.go")
for opt_f in glob.glob(str(lx / "option" / "*xhttp*.go")) + glob.glob(str(lx / "option" / "*sniff_guard*.go")):
    shutil.copy2(opt_f, sb / "option")
    print(f"Copied option: {os.path.basename(opt_f)}")

sg_opt = sb / "option" / "lx_sniff_guard.go"
if sg_opt.exists() and "type LXResolved struct" not in sg_opt.read_text():
    with open(sg_opt, "a") as f:
        f.write("\ntype LXResolved struct {\n\tSniffGuard LXSniffGuardResolved\n}\n")

# Salin helper STDConfigForQUIC dari Leadaxe
for tls_f in glob.glob(str(lx / "common" / "tls" / "*.go")):
    txt = open(tls_f).read()
    if "func STDConfigForQUIC" in txt:
        m_fn = re.search(r'(func STDConfigForQUIC\(.*?^\})', txt, flags=re.MULTILINE | re.DOTALL)
        m_iface = re.search(r'(type lxSTDConvertible interface \{.*?\})', txt, flags=re.DOTALL)
        if m_fn:
            extra = f'package tls\n\nimport (\n\tE "{GH_SG}/common/exceptions"\n)\n\n'
            quic_existing = (sb / "common" / "tls" / "quic.go").read_text() if (sb / "common" / "tls" / "quic.go").exists() else ""
            if "ErrECHOverQUIC" not in quic_existing:
                extra += 'var ErrECHOverQUIC = E.New("ECH is not supported over QUIC")\n\n'
            extra += (m_iface.group(1) if m_iface else "type lxSTDConvertible interface {\n\tSTDConfig() (*STDConfig, error)\n}") + "\n\n"
            (sb / "common" / "tls" / "quic_lx.go").write_text(extra + m_fn.group(1) + "\n")
            print("Generated common/tls/quic_lx.go")
        break

# Daftarkan di transport/v2ray/transport.go
reg_old = sb / "transport" / "v2rayxhttp" / "register.go"
if reg_old.exists():
    reg_old.unlink()

tr_v2 = sb / "transport" / "v2ray" / "transport.go"
t = tr_v2.read_text()
if "v2rayxhttp" not in t:
    t = t.replace("import (", f'import (\n\t"{GH_SB}/transport/v2rayxhttp"', 1)
    parts = t.split("case C.V2RayTransportTypeHTTP:")
    if len(parts) >= 3:
        t = (
            parts[0]
            + 'case C.V2RayTransportTypeXHTTP:\n\t\treturn nil, E.New("xhttp server transport is not supported")\n\tcase C.V2RayTransportTypeHTTP:'
            + parts[1]
            + "case C.V2RayTransportTypeXHTTP:\n\t\treturn v2rayxhttp.NewClient(ctx, dialer, serverAddr, options.XHTTPOptions, tlsConfig)\n\tcase C.V2RayTransportTypeHTTP:"
            + "case C.V2RayTransportTypeHTTP:".join(parts[2:])
        )
    tr_v2.write_text(t)
    print("Registered V2RayTransportTypeXHTTP in transport/v2ray/transport.go")

# 3. Inject OneRing asli dari jhopan/singbox-onering di serverName = options.ServerName
shutil.copy2(or_repo / "onering.go", sb / "common" / "tls" / "onering.go")

for fname in ["std_client.go", "utls_client.go"]:
    fpath = sb / "common" / "tls" / fname
    if fpath.exists():
        txt = fpath.read_text()
        if "ParseOneRing" not in txt:
            if "serverName = options.ServerName" in txt:
                txt = txt.replace(
                    "serverName = options.ServerName",
                    'serverName = options.ServerName\n\t\tif real, _ := ParseOneRing(serverName); real != "" { serverName = real }',
                    1,
                )
                print(f"OneRing jhopan hook (options.ServerName) in {fname}: OK")
            else:
                txt, cnt = re.subn(
                    r'(ServerName\s*[:=]\s*)([^\n,}]+)',
                    r'\1func() string { _s := \2; if real, _ := ParseOneRing(_s); real != "" { return real }; return _s }()',
                    txt,
                    count=1,
                )
                print(f"OneRing fallback hook in {fname}: count={cnt}")
            fpath.write_text(txt)

print("Successfully merged CHIZI eBPF + Leadaxe XHTTP + Jhopan OneRing!")
