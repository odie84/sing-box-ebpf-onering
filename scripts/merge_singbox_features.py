import pathlib, shutil, re

sb = pathlib.Path("sb-upstream")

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

c_v2 = sb / "constant" / "v2ray.go"
t = c_v2.read_text()
if "V2RayTransportTypeXHTTP" not in t:
    t = t.replace('V2RayTransportTypeHTTPUpgrade = "httpupgrade"', 'V2RayTransportTypeHTTPUpgrade = "httpupgrade"\n\tV2RayTransportTypeXHTTP       = "xhttp"')
    c_v2.write_text(t)

o_v2 = sb / "option" / "v2ray_transport.go"
t = o_v2.read_text()
if "V2RayXHTTPOptions" not in t:
    t = t.replace('enum:"http,ws,quic,grpc,httpupgrade"', 'enum:"http,ws,quic,grpc,httpupgrade,xhttp"')
    t = t.replace('HTTPUpgradeOptions V2RayHTTPUpgradeOptions `json:"-"`', 'HTTPUpgradeOptions V2RayHTTPUpgradeOptions `json:"-"`\n\tXHTTPOptions       V2RayXHTTPOptions       `json:"-"`')
    t = t.replace('\tcase C.V2RayTransportTypeHTTPUpgrade:\n\t\tv = o.HTTPUpgradeOptions', '\tcase C.V2RayTransportTypeHTTPUpgrade:\n\t\tv = o.HTTPUpgradeOptions\n\tcase C.V2RayTransportTypeXHTTP:\n\t\tv = o.XHTTPOptions')
    t = t.replace('\tcase C.V2RayTransportTypeHTTPUpgrade:\n\t\tv = &o.HTTPUpgradeOptions', '\tcase C.V2RayTransportTypeHTTPUpgrade:\n\t\tv = &o.HTTPUpgradeOptions\n\tcase C.V2RayTransportTypeXHTTP:\n\t\tv = &o.XHTTPOptions')
    t = t.replace('{Value: C.V2RayTransportTypeHTTPUpgrade, StructType: reflect.TypeFor[V2RayHTTPUpgradeOptions]()},', '{Value: C.V2RayTransportTypeHTTPUpgrade, StructType: reflect.TypeFor[V2RayHTTPUpgradeOptions]()},\n\t\t\t{Value: C.V2RayTransportTypeXHTTP, StructType: reflect.TypeFor[V2RayXHTTPOptions]()},')
    t += '\ntype V2RayXHTTPOptions struct {\n\tHost    string               `json:"host,omitempty"`\n\tPath    string               `json:"path,omitempty"`\n\tMode    string               `json:"mode,omitempty"`\n\tHeaders badoption.HTTPHeader `json:"headers,omitempty"`\n\tExtra   any                  `json:"extra,omitempty"`\n}\n'
    o_v2.write_text(t)

tr_v2 = sb / "transport" / "v2ray" / "transport.go"
t = tr_v2.read_text()
if "v2rayxhttp" not in t:
    t = t.replace(f'"{GH_SB}/transport/v2rayhttpupgrade"', f'"{GH_SB}/transport/v2rayhttpupgrade"\n\t"{GH_SB}/transport/v2rayxhttp"')
    t = t.replace('case C.V2RayTransportTypeHTTPUpgrade:\n\t\treturn v2rayhttpupgrade.NewClient(ctx, dialer, serverAddr, options.HTTPUpgradeOptions, tlsConfig)', 'case C.V2RayTransportTypeHTTPUpgrade:\n\t\treturn v2rayhttpupgrade.NewClient(ctx, dialer, serverAddr, options.HTTPUpgradeOptions, tlsConfig)\n\tcase C.V2RayTransportTypeXHTTP:\n\t\treturn v2rayxhttp.NewClient(ctx, dialer, serverAddr, options.XHTTPOptions, tlsConfig)')
    tr_v2.write_text(t)

# 2. Preserve native CHIZI-0618/sing-box protocol/ebpf
if (sb / "protocol" / "ebpf").exists():
    print("Native CHIZI-0618 protocol/ebpf detected, keeping intact.")

# 3. Inject OneRing SNI-Bug (onering:real:bug -> SNI = bug, InsecureSkipVerify = true)
shutil.copy2("scripts/onering_desync.go.tmpl", sb / "common" / "tls" / "onering_desync.go")

# 3. Inject OneRing SNI-Bug (onering:real:bug -> SNI = bug, InsecureSkipVerify = true)
(sb / "common" / "tls" / "onering.go").write_text(
    'package tls\n\nimport "strings"\n\n'
    'func ParseOneRing(sni string) (string, string) {\n'
    '\tif !strings.HasPrefix(sni, "onering:") {\n\t\treturn "", ""\n\t}\n'
    '\tparts := strings.SplitN(sni[8:], ":", 3)\n'
    '\tif len(parts) >= 2 {\n\t\treturn parts[0], parts[1]\n\t}\n'
    '\treturn parts[0], ""\n'
    '}\n'
)

for fname in ["std_client.go", "utls_client.go"]:
    fpath = sb / "common" / "tls" / fname
    if fpath.exists():
        txt = fpath.read_text()
        if "ParseOneRing" not in txt:
            txt, cnt = re.subn(
                r'(ServerName\s*[:=]\s*)([^\n,}]+)',
                r'\1func() string { _s := \2; if _, bug := ParseOneRing(_s); bug != "" { return bug }; return _s }()',
                txt,
                count=1,
            )
            txt = re.sub(
                r'(InsecureSkipVerify\s*[:=]\s*)([^\n,}]+)',
                r'\1(\2 || strings.HasPrefix(serverName, "onering:"))',
                txt,
                count=1,
            )
            if '"strings"' not in txt:
                txt = txt.replace('import (\n', 'import (\n\t"strings"\n', 1)
            print(f"OneRing SNI-Bug hook in {fname}: count={cnt}")
            fpath.write_text(txt)

oca_dir = sb / "service" / "origin_ca"
if not oca_dir.exists():
    oca_dir.mkdir(parents=True, exist_ok=True)
    (oca_dir / "origin_ca.go").write_text(
        'package origin_ca\n\nimport "crypto/x509"\n\nfunc CertPool() *x509.CertPool { return nil }\n'
    )

print("Successfully merged XHTTP + OneRing Desync onto CHIZI-0618/sing-box!")
