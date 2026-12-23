import pathlib, shutil

sb = pathlib.Path("sb-upstream")
ebpf_repo = pathlib.Path("sb-ebpf")
or_repo = pathlib.Path("onering-kit")

GH_SB = "github.com" + "/sagernet/sing-box"
GH_SG = "github.com" + "/sagernet/sing"

xhttp_dir = sb / "transport" / "v2rayxhttp"
xhttp_dir.mkdir(parents=True, exist_ok=True)

client_go = f'''package v2rayxhttp

func (x *xhttpConn) LocalAddr() net.Addr              {{ return &net.TCPAddr{{}} }}
func (x *xhttpConn) RemoteAddr() net.Addr             {{ return &net.TCPAddr{{}} }}
func (x *xhttpConn) SetDeadline(_ time.Time) error      {{ return nil }}
func (x *xhttpConn) SetReadDeadline(_ time.Time) error  {{ return nil }}
func (x *xhttpConn) SetWriteDeadline(_ time.Time) error {{ return nil }}
func (x *xhttpConn) ReadBuffer(buffer *buf.Buffer) error {{
\t_, err := buffer.ReadOnceFrom(x)
\treturn err
}}


import (
\t"context"
\tstdlibtls "crypto/tls"
\t"io"
\t"net"
\t"net/http"
\t"strings"
\t"sync"
\t"time"

\t"{GH_SB}/adapter"
\t"{GH_SB}/common/tls"
\t"{GH_SB}/option"
\t"{GH_SG}/common"
\t"{GH_SG}/common/buf"
\tM "{GH_SG}/common/metadata"
\tN "{GH_SG}/common/network"
\t"golang.org/x/net/http2"
)

var _ adapter.V2RayClientTransport = (*Client)(nil)

type Client struct {{
\tctx        context.Context
\tdialer     N.Dialer
\tserverAddr M.Socksaddr
\thost       string
\tpath       string
\theaders    http.Header
\ttlsConfig  tls.Config
\tclient     *http.Client
}}

func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayXHTTPOptions, tlsConfig tls.Config) (adapter.V2RayClientTransport, error) {{
\thost := options.Host
\theaders := make(http.Header)
\tfor k, v := range options.Headers {{
\t\tif len(v) > 0 {{
\t\t\theaders[k] = v
\t\t\tif strings.EqualFold(k, "Host") && host == "" {{
\t\t\t\thost = v[0]
\t\t\t}}
\t\t}}
\t}}
\tif host == "" {{
\t\thost = serverAddr.AddrString()
\t}}
\tpath := options.Path
\tif path == "" {{
\t\tpath = "/"
\t}} else if !strings.HasPrefix(path, "/") {{
\t\tpath = "/" + path
\t}}
\tc := &Client{{
\t\tctx:        ctx,
\t\tdialer:     dialer,
\t\tserverAddr: serverAddr,
\t\thost:       host,
\t\tpath:       path,
\t\theaders:    headers,
\t\ttlsConfig:  tlsConfig,
\t}}
\tif tlsConfig != nil {{
\t\ttr := &http2.Transport{{
\t\t\tDialTLSContext: func(ctx context.Context, network, addr string, _ *stdlibtls.Config) (net.Conn, error) {{
\t\t\t\trawConn, err := dialer.DialContext(ctx, N.NetworkTCP, serverAddr)
\t\t\t\tif err != nil {{
\t\t\t\t\treturn nil, err
\t\t\t\t}}
\t\t\t\treturn tls.ClientHandshake(ctx, rawConn, tlsConfig)
\t\t\t}},
\t\t}}
\t\tc.client = &http.Client{{Transport: tr}}
\t}} else {{
\t\ttr := &http.Transport{{
\t\t\tDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {{
\t\t\t\treturn dialer.DialContext(ctx, N.NetworkTCP, serverAddr)
\t\t\t}},
\t\t}}
\t\tc.client = &http.Client{{Transport: tr}}
\t}}
\treturn c, nil
}}
func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {{
\tpr, pw := io.Pipe()
\tscheme := "http"
\tif c.tlsConfig != nil {{
\t\tscheme = "https"
\t}}
\treqURL := scheme + "://" + c.host + c.path
\treq, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, pr)
\tif err != nil {{
\t\t_ = pr.Close()
\t\t_ = pw.Close()
\t\treturn nil, err
\t}}
\treq.Host = c.host
\tfor k, v := range c.headers {{
\t\treq.Header[k] = append([]string(nil), v...)
\t}}
\treq.Header.Set("Content-Type", "application/octet-stream")
\trespCh := make(chan *http.Response, 1)
\terrCh := make(chan error, 1)
\tgo func() {{
\t\tresp, doErr := c.client.Do(req)
\t\tif doErr != nil {{
\t\t\terrCh <- doErr
\t\t\treturn
\t\t}}
\t\trespCh <- resp
\t}}()
\treturn &xhttpConn{{
\t\twriter: pw,
\t\trespCh: respCh,
\t\terrCh:  errCh,
\t}}, nil
}}

func (c *Client) Close() error {{
\tc.client.CloseIdleConnections()
\treturn nil
}}

type xhttpConn struct {{
\twriter  *io.PipeWriter
\trespCh  chan *http.Response
\terrCh   chan error
\tonce    sync.Once
\treader  io.ReadCloser
\tinitErr error
}}

func (x *xhttpConn) ensureReader() error {{
\tx.once.Do(func() {{
\t\tselect {{
\t\tcase resp := <-x.respCh:
\t\t\tx.reader = resp.Body
\t\tcase err := <-x.errCh:
\t\t\tx.initErr = err
\t\t}}
\t}})
\treturn x.initErr
}}

func (x *xhttpConn) Read(p []byte) (int, error) {{
\tif err := x.ensureReader(); err != nil {{
\t\treturn 0, err
\t}}
\treturn x.reader.Read(p)
}}

func (x *xhttpConn) Write(p []byte) (int, error) {{
\treturn x.writer.Write(p)
}}

func (x *xhttpConn) Close() error {{
\t_ = x.writer.Close()
\tif x.reader != nil {{
\t\t_ = x.reader.Close()
\t}}
\treturn nil
}}

func (x *xhttpConn) LocalAddr() net.Addr              {{ return &net.TCPAddr{{}} }}
func (x *xhttpConn) RemoteAddr() net.Addr             {{ return &net.TCPAddr{{}} }}
func (x *xhttpConn) SetDeadline(_ time.Time) error    {{ return nil }}
func (x *xhttpConn) ReadBuffer(buffer *buf.Buffer) error {{
\t_, err := buffer.ReadOnceFrom(x)
\treturn err
}}
func (x *xhttpConn) WriteBuffer(buffer *buf.Buffer) error {{
\tdefer buffer.Release()
\treturn common.Error(x.Write(buffer.Bytes()))
}}
'''
(xhttp_dir / "client.go").write_text(client_go)

c_v2 = sb / "constant" / "v2ray.go"
if c_v2.exists():
    t = c_v2.read_text()
    if "V2RayTransportTypeXHTTP" not in t:
        t = t.replace('V2RayTransportTypeHTTPUpgrade = "httpupgrade"', 'V2RayTransportTypeHTTPUpgrade = "httpupgrade"\n\tV2RayTransportTypeXHTTP       = "xhttp"')
        c_v2.write_text(t)

o_v2 = sb / "option" / "v2ray_transport.go"
if o_v2.exists():
    t = o_v2.read_text()
    if "V2RayXHTTPOptions" not in t:
        t = t.replace('HTTPUpgradeOptions V2RayHTTPUpgradeOptions `json:"-"`', 'HTTPUpgradeOptions V2RayHTTPUpgradeOptions `json:"-"`\n\tXHTTPOptions       V2RayXHTTPOptions       `json:"-"`')
        t = t.replace('case C.V2RayTransportTypeHTTPUpgrade:\n\t\to.Value = &o.HTTPUpgradeOptions', 'case C.V2RayTransportTypeHTTPUpgrade:\n\t\to.Value = &o.HTTPUpgradeOptions\n\tcase C.V2RayTransportTypeXHTTP:\n\t\to.Value = &o.XHTTPOptions')
        t += '''
type V2RayXHTTPOptions struct {
\tHost    string               `json:"host,omitempty"`
\tPath    string               `json:"path,omitempty"`
\tMode    string               `json:"mode,omitempty"`
\tHeaders badoption.HTTPHeader `json:"headers,omitempty"`
}
'''
        o_v2.write_text(t)

tr_v2 = sb / "transport" / "v2ray" / "transport.go"
if tr_v2.exists():
    t = tr_v2.read_text()
    if "v2rayxhttp" not in t:
        t = t.replace(f'"{GH_SB}/transport/v2rayhttpupgrade"', f'"{GH_SB}/transport/v2rayhttpupgrade"\n\t"{GH_SB}/transport/v2rayxhttp"')
        t = t.replace('case C.V2RayTransportTypeHTTPUpgrade:\n\t\treturn v2rayhttpupgrade.NewClient(ctx, dialer, serverAddr, options.HTTPUpgradeOptions, tlsConfig)', 'case C.V2RayTransportTypeHTTPUpgrade:\n\t\treturn v2rayhttpupgrade.NewClient(ctx, dialer, serverAddr, options.HTTPUpgradeOptions, tlsConfig)\n\tcase C.V2RayTransportTypeXHTTP:\n\t\treturn v2rayxhttp.NewClient(ctx, dialer, serverAddr, options.XHTTPOptions, tlsConfig)')
        tr_v2.write_text(t)

if ebpf_repo.exists():
    for rel in ["protocol/ebpf", "inbound/ebpf", "experimental/ebpf", "option/ebpf.go"]:
        src_p = ebpf_repo / rel
        dst_p = sb / rel
        if src_p.is_dir():
            shutil.copytree(src_p, dst_p, dirs_exist_ok=True)
        elif src_p.is_file():
            shutil.copy2(src_p, dst_p)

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
