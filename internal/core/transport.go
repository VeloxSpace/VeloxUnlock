package core

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
)

// ProxyConfig holds parsed proxy parameters.
type ProxyConfig struct {
	Raw       string
	Protocol  string // socks5 | socks5h | http | https
	Host      string
	Port      int
	Username  string
	Password  string
	HasAuth   bool
	RemoteDNS bool
}

// ParseProxyURL parses socks5://, socks5h://, http://, https://, or bare host:port.
// By default socks5:// upgrades hostname resolution to remote DNS (ATYP=0x03) to prevent leaks.
func ParseProxyURL(raw string, localDNS bool) (*ProxyConfig, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if !strings.Contains(raw, "://") {
		raw = "socks5h://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL: %s", Redact(err.Error()))
	}
	proto := strings.ToLower(u.Scheme)
	switch proto {
	case "socks", "socks5", "socks5h":
		proto = "socks5h"
		if localDNS && strings.ToLower(u.Scheme) == "socks5" {
			proto = "socks5"
		}
	case "http", "https":
	default:
		return nil, fmt.Errorf("unsupported proxy protocol %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("missing proxy host")
	}
	portStr := u.Port()
	var port int
	if portStr == "" {
		switch proto {
		case "https":
			port = 443
		case "http":
			port = 8080
		default:
			port = 1080
		}
	} else {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid proxy port %q", portStr)
		}
		port = p
	}

	cfg := &ProxyConfig{
		Raw:       raw,
		Protocol:  proto,
		Host:      host,
		Port:      port,
		RemoteDNS: !localDNS && (proto == "socks5h" || proto == "socks5"),
	}
	if u.User != nil {
		cfg.HasAuth = true
		cfg.Username = u.User.Username()
		cfg.Password, _ = u.User.Password()
	}
	return cfg, nil
}

// Response is a bounded HTTP response with redirect chain and actual IP family metadata.
type Response struct {
	URL           string
	FinalURL      string
	RedirectChain []string
	Status        int
	StatusText    string
	Headers       http.Header
	Body          string
	IPVersion     string // "v4" | "v6" | ""
	Truncated     bool
	LatencyMs     int64
}

// RequestOptions configures a single HTTP call.
type RequestOptions struct {
	Method          string
	Headers         map[string]string
	Body            string
	Timeout         time.Duration
	FollowRedirects *bool
	MaxRedirects    int
	Retries         *int
}

// Client is a reusable, leak-free HTTP client with Chrome uTLS fingerprinting and SOCKS5h support.
// No shared CookieJar is attached — every request is completely cookie-isolated across platforms.
type Client struct {
	httpClient  *http.Client
	transport   *http.Transport
	proxy       *ProxyConfig
	ipVersion   string
	sourceIP    string
	timeout     time.Duration
	retries     int
	useUTLS     bool
	limiter     *Limiter
	requests    atomic.Int64
	connsMu     sync.Mutex
	activeConns map[net.Conn]struct{}
}

// SetLimiter attaches a shared request-level concurrency limiter.
func (c *Client) SetLimiter(l *Limiter) {
	c.limiter = l
}

// PeakConcurrency returns the true peak simultaneous HTTP requests observed by the limiter.
func (c *Client) PeakConcurrency() int64 {
	if c.limiter != nil {
		return c.limiter.Peak()
	}
	return 0
}

// NewClient constructs a single reusable client bound to one egress configuration.
func NewClient(proxyCfg *ProxyConfig, ipVersion, sourceIP string, timeout time.Duration, retries int, useUTLS bool) *Client {
	if timeout <= 0 {
		timeout = 7 * time.Second
	}
	c := &Client{
		proxy:       proxyCfg,
		ipVersion:   ipVersion,
		sourceIP:    sourceIP,
		timeout:     timeout,
		retries:     retries,
		useUTLS:     useUTLS,
		activeConns: make(map[net.Conn]struct{}),
	}
	c.transport = &http.Transport{
		DisableKeepAlives:   true, // zero idle sockets lingering after exit
		MaxIdleConns:        0,
		TLSHandshakeTimeout: timeout,
		// No ResponseHeaderTimeout: the per-request context deadline in
		// doOnce already bounds header wait, and a transport-level cap
		// would silently override a longer RequestOptions.Timeout.
		DialContext:    c.dialContext,
		DialTLSContext: c.dialTLSContext,
	}
	c.httpClient = &http.Client{
		Transport: c.transport,
		// Jar is intentionally nil: complete cookie isolation between probes.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return c
}

func (c *Client) trackConn(conn net.Conn) net.Conn {
	c.connsMu.Lock()
	c.activeConns[conn] = struct{}{}
	c.connsMu.Unlock()
	return &trackedConn{Conn: conn, onClose: func() {
		c.connsMu.Lock()
		delete(c.activeConns, conn)
		c.connsMu.Unlock()
	}}
}

type trackedConn struct {
	net.Conn
	once    sync.Once
	onClose func()
}

func (tc *trackedConn) Close() error {
	tc.once.Do(tc.onClose)
	return tc.Conn.Close()
}

// Close forcibly terminates all active and idle connections immediately.
func (c *Client) Close() {
	c.transport.CloseIdleConnections()
	c.connsMu.Lock()
	conns := make([]net.Conn, 0, len(c.activeConns))
	for conn := range c.activeConns {
		conns = append(conns, conn)
	}
	c.activeConns = make(map[net.Conn]struct{})
	c.connsMu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
}

// RequestCount returns total HTTP requests executed through this client.
func (c *Client) RequestCount() int64 { return c.requests.Load() }

// ActiveConns returns currently tracked open connections.
func (c *Client) ActiveConns() int {
	c.connsMu.Lock()
	defer c.connsMu.Unlock()
	return len(c.activeConns)
}

// TLSMode returns the active TLS stack description.
func (c *Client) TLSMode() string {
	if c.useUTLS {
		return "uTLS/Chrome131"
	}
	return "stdlib/TLS1.3"
}

func (c *Client) baseDialer(forProxy bool) *net.Dialer {
	d := &net.Dialer{Timeout: c.timeout, KeepAlive: -1}
	if !forProxy && c.sourceIP != "" {
		if ip := net.ParseIP(c.sourceIP); ip != nil {
			d.LocalAddr = &net.TCPAddr{IP: ip}
		}
	}
	return d
}

func (c *Client) tcpNetwork(forProxy bool) string {
	if forProxy {
		return "tcp"
	}
	switch c.ipVersion {
	case "4":
		return "tcp4"
	case "6":
		return "tcp6"
	default:
		return "tcp"
	}
}

func (c *Client) dialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	if c.proxy == nil {
		conn, err := c.baseDialer(false).DialContext(ctx, c.tcpNetwork(false), addr)
		if err != nil {
			return nil, err
		}
		return c.trackConn(conn), nil
	}
	if c.proxy.Protocol == "socks5h" || c.proxy.Protocol == "socks5" {
		return c.dialSOCKS5(ctx, addr)
	}
	return c.dialHTTPProxy(ctx, addr)
}

func (c *Client) dialTLSContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	raw, err := c.dialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}

	isIP := net.ParseIP(host) != nil
	if !c.useUTLS {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if !isIP {
			cfg.ServerName = host
		}
		tconn := tls.Client(raw, cfg)
		if err := tconn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return tconn, nil
	}

	// Matches DefaultUA (Chrome/131.0.0.0); forces HTTP/1.1 ALPN for stdlib net/http compatibility.
	cfg := &utls.Config{MinVersion: utls.VersionTLS12}
	if !isIP {
		cfg.ServerName = host
	}
	uconn := utls.UClient(raw, cfg, utls.HelloChrome_131)
	if err := uconn.BuildHandshakeState(); err == nil {
		for _, ext := range uconn.Extensions {
			if alpn, ok := ext.(*utls.ALPNExtension); ok {
				alpn.AlpnProtocols = []string{"http/1.1"}
			}
		}
	}
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return uconn, nil
}

// dialSOCKS5 implements RFC 1928 + RFC 1929 with strict context cancellation and ATYP=0x03 remote DNS.
func (c *Client) dialSOCKS5(ctx context.Context, targetAddr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}

	proxyAddr := net.JoinHostPort(c.proxy.Host, strconv.Itoa(c.proxy.Port))
	conn, err := c.baseDialer(true).DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	conn = c.trackConn(conn)

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-done:
		}
	}()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	fail := func(err error) (net.Conn, error) {
		_ = conn.Close()
		return nil, err
	}

	if c.proxy.HasAuth {
		if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			return fail(err)
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return fail(err)
		}
	}
	methodResp := make([]byte, 2)
	if _, err := io.ReadFull(conn, methodResp); err != nil {
		return fail(err)
	}
	if methodResp[0] != 0x05 {
		return fail(fmt.Errorf("invalid SOCKS5 version %d", methodResp[0]))
	}
	if methodResp[1] == 0xff {
		return fail(errors.New("SOCKS5 proxy rejected all auth methods"))
	}
	if methodResp[1] == 0x02 {
		uBytes := []byte(c.proxy.Username)
		pBytes := []byte(c.proxy.Password)
		if len(uBytes) > 255 || len(pBytes) > 255 {
			return fail(errors.New("SOCKS5 credentials exceed 255 bytes"))
		}
		buf := make([]byte, 0, 3+len(uBytes)+len(pBytes))
		buf = append(buf, 0x01, byte(len(uBytes)))
		buf = append(buf, uBytes...)
		buf = append(buf, byte(len(pBytes)))
		buf = append(buf, pBytes...)
		if _, err := conn.Write(buf); err != nil {
			return fail(err)
		}
		authResp := make([]byte, 2)
		if _, err := io.ReadFull(conn, authResp); err != nil {
			return fail(err)
		}
		if authResp[1] != 0x00 {
			return fail(errors.New("SOCKS5 authentication failed"))
		}
	}

	var req []byte
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else if c.proxy.RemoteDNS {
		if len(host) > 255 {
			return fail(errors.New("hostname exceeds 255 bytes"))
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	} else {
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(ips) == 0 {
			return fail(fmt.Errorf("local DNS lookup failed for %s: %w", host, err))
		}
		if ip4 := ips[0].IP.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ips[0].IP.To16()...)
		}
	}
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, uint16(port))
	req = append(req, portBuf...)
	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}

	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fail(err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		return fail(fmt.Errorf("SOCKS5 CONNECT failed (code %d)", reply[1]))
	}
	switch reply[3] {
	case 0x01:
		if _, err := io.CopyN(io.Discard, conn, 6); err != nil {
			return fail(err)
		}
	case 0x04:
		if _, err := io.CopyN(io.Discard, conn, 18); err != nil {
			return fail(err)
		}
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return fail(err)
		}
		if _, err := io.CopyN(io.Discard, conn, int64(lb[0])+2); err != nil {
			return fail(err)
		}
	default:
		return fail(fmt.Errorf("unknown SOCKS5 ATYP %d", reply[3]))
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Time{})
	}
	return conn, nil
}

// bufferedConn preserves any bytes already read into bufio.Reader during HTTP proxy CONNECT handshake.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (bc *bufferedConn) Read(p []byte) (int, error) {
	return bc.r.Read(p)
}

func (c *Client) dialHTTPProxy(ctx context.Context, targetAddr string) (net.Conn, error) {
	proxyAddr := net.JoinHostPort(c.proxy.Host, strconv.Itoa(c.proxy.Port))
	conn, err := c.baseDialer(true).DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	conn = c.trackConn(conn)
	if c.proxy.Protocol == "https" {
		tconn := tls.Client(conn, &tls.Config{ServerName: c.proxy.Host, MinVersion: tls.VersionTLS12})
		if err := tconn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tconn
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: close\r\n", targetAddr, targetAddr)
	if c.proxy.HasAuth {
		tok := base64.StdEncoding.EncodeToString([]byte(c.proxy.Username + ":" + c.proxy.Password))
		fmt.Fprintf(&sb, "Proxy-Authorization: Basic %s\r\n", tok)
	}
	sb.WriteString("\r\n")
	if _, err := io.WriteString(conn, sb.String()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("HTTP proxy CONNECT failed: %s", resp.Status)
	}
	return &bufferedConn{Conn: conn, r: br}, nil
}

func ipFamilyFromAddr(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return ""
	}
	if ip.To4() != nil {
		return "v4"
	}
	return "v6"
}

// Do executes an HTTP request with true context cancellation, manual redirects, and bounded body/gzip caps.
func (c *Client) Do(parentCtx context.Context, rawURL string, opts RequestOptions) (*Response, error) {
	start := time.Now()
	method := strings.ToUpper(opts.Method)
	if method == "" {
		method = http.MethodGet
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = c.timeout
	}
	follow := true
	if opts.FollowRedirects != nil {
		follow = *opts.FollowRedirects
	}
	maxRedir := opts.MaxRedirects
	if maxRedir <= 0 {
		maxRedir = MaxRedirects
	}
	retries := c.retries
	if opts.Retries != nil {
		retries = *opts.Retries
	}

	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if parentCtx.Err() != nil {
			return nil, parentCtx.Err()
		}
		resp, err := c.doOnce(parentCtx, method, rawURL, opts, timeout, follow, maxRedir)
		if err == nil {
			resp.LatencyMs = time.Since(start).Milliseconds()
			return resp, nil
		}
		lastErr = err
		if !errors.Is(err, context.DeadlineExceeded) && !strings.Contains(strings.ToLower(err.Error()), "timeout") {
			break
		}
	}
	return nil, errors.New(Redact(lastErr.Error()))
}

func isSameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func isSensitiveHeader(k string) bool {
	lk := strings.ToLower(k)
	switch lk {
	case "authorization", "proxy-authorization", "cookie", "x-api-key", "api-key",
		"x-goog-api-key", "x-auth-token", "x-access-token", "x-session-token",
		"x-csrf-token", "x-xsrf-token", "anthropic-version":
		return true
	}
	// Err on the side of stripping: any key/auth/token/secret/session-ish header.
	for _, frag := range []string{"api-key", "apikey", "auth", "token", "secret", "password", "session", "credential"} {
		if strings.Contains(lk, frag) {
			return true
		}
	}
	return false
}

func (c *Client) doOnce(parentCtx context.Context, method, rawURL string, opts RequestOptions, timeout time.Duration, follow bool, maxRedir int) (*Response, error) {
	var observedFamily string
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if c.proxy == nil && info.Conn != nil {
				observedFamily = ipFamilyFromAddr(info.Conn.RemoteAddr())
			}
		},
	}

	curMethod := method
	curBody := opts.Body
	curHeaders := make(map[string]string, len(opts.Headers))
	for k, v := range opts.Headers {
		curHeaders[k] = v
	}

	currentURL := rawURL
	chain := []string{currentURL}
	for hop := 0; hop <= maxRedir; hop++ {
		// Queueing for a limiter slot must not consume the per-request
		// timeout: in a full run most probes queue behind the cap, and
		// starting the clock before Acquire turned that queue wait into
		// spurious ERRORs for late (Asia-Pacific) probes. The timeout
		// starts once the slot is held; the parent watchdog still bounds
		// the total wait.
		if err := c.limiter.Acquire(parentCtx); err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(parentCtx, timeout)
		defer cancel()
		ctx = httptrace.WithClientTrace(ctx, trace)

		var bodyReader io.Reader
		if curBody != "" {
			bodyReader = bytes.NewBufferString(curBody)
		}
		req, err := http.NewRequestWithContext(ctx, curMethod, currentURL, bodyReader)
		if err != nil {
			c.limiter.Release()
			return nil, err
		}
		req.Close = true
		req.Header.Set("User-Agent", DefaultUA)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		req.Header.Set("Accept-Encoding", "gzip")
		for k, v := range curHeaders {
			req.Header.Set(k, v)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			c.limiter.Release()
			return nil, err
		}
		c.requests.Add(1)

		loc := resp.Header.Get("Location")
		if follow && loc != "" && (resp.StatusCode == 301 || resp.StatusCode == 302 || resp.StatusCode == 303 || resp.StatusCode == 307 || resp.StatusCode == 308) {
			_ = resp.Body.Close()
			c.limiter.Release()
			if hop >= maxRedir {
				return nil, fmt.Errorf("too many redirects (>%d)", maxRedir)
			}
			base, err := url.Parse(currentURL)
			if err == nil {
				if next, err := base.Parse(loc); err == nil {
					if !isSameOrigin(base, next) {
						for k := range curHeaders {
							if isSensitiveHeader(k) {
								delete(curHeaders, k)
							}
						}
					}
					if resp.StatusCode == http.StatusSeeOther || ((resp.StatusCode == http.StatusMovedPermanently || resp.StatusCode == http.StatusFound) && curMethod == http.MethodPost) {
						curMethod = http.MethodGet
						curBody = ""
						for k := range curHeaders {
							lk := strings.ToLower(k)
							if lk == "content-length" || lk == "content-type" {
								delete(curHeaders, k)
							}
						}
					}
					currentURL = next.String()
					chain = append(chain, currentURL)
					continue
				}
			}
		}

		limited := io.LimitReader(resp.Body, MaxBodyBytes+1)
		rawBytes, readErr := io.ReadAll(limited)
		_ = resp.Body.Close()
		c.limiter.Release()
		if readErr != nil && len(rawBytes) == 0 {
			return nil, readErr
		}
		truncated := len(rawBytes) > MaxBodyBytes
		if truncated {
			rawBytes = rawBytes[:MaxBodyBytes]
		}
		if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") && len(rawBytes) > 0 {
			if gz, err := gzip.NewReader(bytes.NewReader(rawBytes)); err == nil {
				dec, decErr := io.ReadAll(io.LimitReader(gz, MaxDecompressedBytes+1))
				_ = gz.Close()
				if len(dec) > MaxDecompressedBytes {
					truncated = true
					rawBytes = dec[:MaxDecompressedBytes]
				} else if decErr == nil || len(dec) > 0 {
					rawBytes = dec
				}
			}
		}

		if observedFamily == "" && c.proxy == nil {
			switch c.ipVersion {
			case "4":
				observedFamily = "v4"
			case "6":
				observedFamily = "v6"
			}
		}

		return &Response{
			URL:           rawURL,
			FinalURL:      currentURL,
			RedirectChain: chain,
			Status:        resp.StatusCode,
			StatusText:    resp.Status,
			Headers:       resp.Header,
			Body:          string(rawBytes),
			IPVersion:     observedFamily,
			Truncated:     truncated,
		}, nil
	}
	return nil, fmt.Errorf("too many redirects (>%d)", maxRedir)
}

// IntPtr returns a pointer to an int literal.
func IntPtr(n int) *int { return &n }

// Get is a convenience wrapper for GET requests.
func (c *Client) Get(ctx context.Context, rawURL string, headers ...map[string]string) (*Response, error) {
	var h map[string]string
	if len(headers) > 0 {
		h = headers[0]
	}
	return c.Do(ctx, rawURL, RequestOptions{Method: http.MethodGet, Headers: h})
}

// Post is a convenience wrapper for POST requests.
func (c *Client) Post(ctx context.Context, rawURL, contentType, body string, headers ...map[string]string) (*Response, error) {
	h := map[string]string{"Content-Type": contentType}
	if len(headers) > 0 {
		for k, v := range headers[0] {
			h[k] = v
		}
	}
	return c.Do(ctx, rawURL, RequestOptions{Method: http.MethodPost, Headers: h, Body: body})
}

// BoolPtr returns a pointer to a bool literal.
func BoolPtr(b bool) *bool { return &b }
