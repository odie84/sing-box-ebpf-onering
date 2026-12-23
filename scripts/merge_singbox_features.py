import pathlib, shutil, re

sb = pathlib.Path("sb-upstream")
ebpf_repo = pathlib.Path("sb-ebpf")
or_repo = pathlib.Path("onering-kit")

GH_SB = "github.com" + "/sagernet/sing-box"
GH_SG = "github.com" + "/sagernet/sing"

# 1. Inject XHTTP transport (transport/v2rayxhttp)
xhttp_dir = sb / "transport" / "v2rayxhttp"
xhttp_dir.mkdir(parents=True, exist_ok=True)

tmpl = pathlib.Path("scripts/xhttp_client.go.tmpl").read_text()
proper_imports = (
    'import (\n'
    '\t"bytes"\n'
    '\t"context"\n'
    '\t"crypto/rand"\n'
    '\tstdlibtls "crypto/tls"\n'
    '\t"encoding/hex"\n'
    '\t"fmt"\n'
    '\t"io"\n'
    '\t"net"\n'
    '\t"net/http"\n'
    '\t"strings"\n'
    '\t"sync"\n'
    '\t"sync/atomic"\n'
    '\t"time"\n\n'
    f'\t"{GH_SB}/adapter"\n'
    f'\t"{GH_SB}/common/tls"\n'
    f'\t"{GH_SB}/option"\n'
    f'\t"{GH_SG}/common"\n'
    f'\t"{GH_SG}/common/buf"\n'
    f'\tM "{GH_SG}/common/metadata"\n'
    f'\tN "{GH_SG}/common/network"\n'
    '\t"golang.org/x/net/http2"\n'
    ')'
)

client_code = re.sub(r'import\s*\([\s\S]*?\)', proper_imports, tmpl, count=1)
(xhttp_dir / "client.go").write_text(client_code)

# Register V2RayTransportTypeXHTTP in constant/v2ray.go
c_v2 = sb / "constant" / "v2ray.go"
if c_v2.exists():
    t = c_v2.read_text()
    if "V2RayTransportTypeXHTTP" not in t:
        t = t.replace('V2RayTransportTypeHTTPUpgrade = "httpupgrade"', 'V2RayTransportTypeHTTPUpgrade = "httpupgrade"\n\tV2RayTransportTypeXHTTP       = "xhttp"')
        c_v2.write_text(t)

# Register V2RayXHTTPOptions in option/v2ray_transport.go
o_v2 = sb / "option" / "v2ray_transport.go"
t = o_v2.read_text()
if "V2RayXHTTPOptions" not in t:
    t = t.replace('enum:"http,ws,quic,grpc,httpupgrade"', 'enum:"http,ws,quic,grpc,httpupgrade,xhttp"')
    t = t.replace('HTTPUpgradeOptions V2RayHTTPUpgradeOptions `json:"-"`', 'HTTPUpgradeOptions V2RayHTTPUpgradeOptions `json:"-"`\n\tXHTTPOptions       V2RayXHTTPOptions       `json:"-"`')
    t = t.replace('\tcase C.V2RayTransportTypeHTTPUpgrade:\n\t\tv = o.HTTPUpgradeOptions', '\tcase C.V2RayTransportTypeHTTPUpgrade:\n\t\tv = o.HTTPUpgradeOptions\n\tcase C.V2RayTransportTypeXHTTP:\n\t\tv = o.XHTTPOptions')
    t = t.replace('\tcase C.V2RayTransportTypeHTTPUpgrade:\n\t\tv = &o.HTTPUpgradeOptions', '\tcase C.V2RayTransportTypeHTTPUpgrade:\n\t\tv = &o.HTTPUpgradeOptions\n\tcase C.V2RayTransportTypeXHTTP:\n\t\tv = &o.XHTTPOptions')
    t = t.replace('{Value: C.V2RayTransportTypeHTTPUpgrade, StructType: reflect.TypeFor[V2RayHTTPUpgradeOptions]()},', '{Value: C.V2RayTransportTypeHTTPUpgrade, StructType: reflect.TypeFor[V2RayHTTPUpgradeOptions]()},\n\t\t\t{Value: C.V2RayTransportTypeXHTTP, StructType: reflect.TypeFor[V2RayXHTTPOptions]()},')
    t += '''
type V2RayXHTTPOptions struct {
\tHost    string               `json:"host,omitempty"`
\tPath    string               `json:"path,omitempty"`
\tMode    string               `json:"mode,omitempty"`
\tHeaders badoption.HTTPHeader `json:"headers,omitempty"`
\tExtra   any                  `json:"extra,omitempty"`
}
'''
    o_v2.write_text(t)

# Register in transport/v2ray/transport.go
tr_v2 = sb / "transport" / "v2ray" / "transport.go"
if tr_v2.exists():
    t = tr_v2.read_text()
    if "v2rayxhttp" not in t:
        t = t.replace(f'"{GH_SB}/transport/v2rayhttpupgrade"', f'"{GH_SB}/transport/v2rayhttpupgrade"\n\t"{GH_SB}/transport/v2rayxhttp"')
        t = t.replace('case C.V2RayTransportTypeHTTPUpgrade:\n\t\treturn v2rayhttpupgrade.NewClient(ctx, dialer, serverAddr, options.HTTPUpgradeOptions, tlsConfig)', 'case C.V2RayTransportTypeHTTPUpgrade:\n\t\treturn v2rayhttpupgrade.NewClient(ctx, dialer, serverAddr, options.HTTPUpgradeOptions, tlsConfig)\n\tcase C.V2RayTransportTypeXHTTP:\n\t\treturn v2rayxhttp.NewClient(ctx, dialer, serverAddr, options.XHTTPOptions, tlsConfig)')
        tr_v2.write_text(t)

# 2. Inject eBPF packages from fork if present
if ebpf_repo.exists():
    for rel in ["protocol/ebpf", "inbound/ebpf", "experimental/ebpf", "option/ebpf.go"]:
        src_p = ebpf_repo / rel
        dst_p = sb / rel
        if src_p.is_dir():
            shutil.copytree(src_p, dst_p, dirs_exist_ok=True)
        elif src_p.is_file():
            shutil.copy2(src_p, dst_p)

# 3. Inject OneRing v2 from jhopan/singbox-onering
if (or_repo / "onering.go").exists():
    shutil.copy2(or_repo / "onering.go", sb / "common" / "tls" / "onering.go")
    for fname, call_pat in [
        ("std_client.go", "tlsConn := tls.Client(conn, c.config)"),
        ("utls_client.go", "tlsConn := utls.UClient(conn, c.config"),
    ]:
        fpath = sb / "common" / "tls" / fname
        if fpath.exists():
            txt = fpath.read_text()
            if "ParseOneRing" not in txt and call_pat in txt:
                hook = (
                    'orSpec := ParseOneRing(c.config.ServerName)\n'
                    '\tcfgUse := c.config\n'
                    '\tif orSpec.Active {\n'
                    '\t\tcfgUse = c.config.Clone()\n'
                    '\t\tcfgUse.ServerName = orSpec.Real\n'
                    '\t\tif orSpec.Mode == "front" { cfgUse.ServerName = orSpec.Bug; cfgUse.InsecureSkipVerify = true }\n'
                    '\t\tconn = wrapOneRingConn(conn, orSpec)\n'
                    '\t}\n\t' + call_pat.replace("c.config", "cfgUse")
                )
                fpath.write_text(txt.replace(call_pat, hook, 1))

print("Successfully merged XHTTP + eBPF + OneRing v2 into sb-upstream!")
