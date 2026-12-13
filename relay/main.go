package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const (
	targetURLHeader   = "X-Target-Url"
	defaultPort       = "8080"
	dialTimeout       = 10 * time.Second
	keepAlive         = 30 * time.Second
	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 90 * time.Second
	shutdownTimeout   = 10 * time.Second
)

var (
	errBlockedAddress = errors.New("target resolved to non-public IP address")
	errNoAddresses    = errors.New("target host resolved to no IP addresses")
	errInvalidTarget  = errors.New("invalid X-Target-Url header")
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	err := run(logger)
	if err != nil {
		logger.Error("server exited with error", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	port := os.Getenv("PORT")
	if port == "" {
		port = defaultPort
	}

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           newHandler(newSafeTransport(), logger),
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
	}

	ctx, stop := signal.NotifyContext(
		context.Background(),
		syscall.SIGINT,
		syscall.SIGTERM,
	)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", srv.Addr)
		serveErr := srv.ListenAndServe()
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(
			context.Background(),
			shutdownTimeout,
		)
		defer cancel()
		err := srv.Shutdown(shutdownCtx)
		if err != nil {
			return fmt.Errorf("shutdown server: %w", err)
		}
		return nil
	}
}

func newHandler(
	transport http.RoundTripper,
	logger *slog.Logger,
) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target, err := parseTargetURL(r.Header.Get(targetURLHeader))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		proxy := &httputil.ReverseProxy{
			Transport:     transport,
			FlushInterval: -1,
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.Out.URL = target
				pr.Out.Host = target.Host
				stripIncomingHeaders(pr.Out.Header)
			},
			ErrorHandler: func(
				rw http.ResponseWriter,
				_ *http.Request,
				proxyErr error,
			) {
				logger.Warn(
					"upstream request failed",
					"host", target.Host,
					"error", proxyErr,
				)
				if errors.Is(proxyErr, errBlockedAddress) {
					http.Error(
						rw,
						"Forbidden target address",
						http.StatusForbidden,
					)
					return
				}
				http.Error(rw, "Bad Gateway", http.StatusBadGateway)
			},
		}
		proxy.ServeHTTP(w, r)
	})
}

func parseTargetURL(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, errInvalidTarget
	}
	parsed, err := url.Parse(raw)
	if err != nil ||
		parsed.Scheme != "https" ||
		parsed.Hostname() == "" ||
		parsed.User != nil {
		return nil, errInvalidTarget
	}
	return parsed, nil
}

func stripIncomingHeaders(h http.Header) {
	for name := range h {
		lower := strings.ToLower(name)
		if lower == "x-target-url" ||
			lower == "x-serverless-authorization" ||
			lower == "x-cloud-trace-context" ||
			lower == "traceparent" ||
			lower == "tracestate" ||
			lower == "forwarded" ||
			strings.HasPrefix(lower, "x-forwarded-") {
			h.Del(name)
		}
	}
}

func newSafeTransport() *http.Transport {
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: keepAlive,
	}
	return &http.Transport{
		DialContext: func(
			ctx context.Context,
			network, address string,
		) (net.Conn, error) {
			return safeDialContext(
				ctx,
				dialer,
				net.DefaultResolver,
				network,
				address,
			)
		},
		ForceAttemptHTTP2:     true,
		IdleConnTimeout:       idleTimeout,
		TLSHandshakeTimeout:   dialTimeout,
		ExpectContinueTimeout: time.Second,
	}
}

func resolvePublicIPs(
	ctx context.Context,
	resolver *net.Resolver,
	host string,
) ([]net.IPAddr, error) {
	ips, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("lookup %s: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, errNoAddresses
	}
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip.IP)
		if !ok || !isPublicAddr(addr) {
			return nil, errBlockedAddress
		}
	}
	return ips, nil
}

func safeDialContext(
	ctx context.Context,
	dialer *net.Dialer,
	resolver *net.Resolver,
	network string,
	address string,
) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("split host port: %w", err)
	}

	ips, err := resolvePublicIPs(ctx, resolver, host)
	if err != nil {
		return nil, err
	}

	var lastErr error
	for _, ip := range ips {
		target := net.JoinHostPort(ip.IP.String(), port)
		conn, dialErr := dialer.DialContext(ctx, network, target)
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, fmt.Errorf("dial %s: %w", host, lastErr)
}

func isPublicAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() ||
		!addr.IsGlobalUnicast() ||
		addr.IsPrivate() ||
		addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return false
	}
	return !isReservedPrefix(addr)
}

func isReservedPrefix(addr netip.Addr) bool {
	blocked := []string{
		"0.0.0.0/8",
		"100.64.0.0/10",
		"192.0.0.0/24",
		"198.18.0.0/15",
		"240.0.0.0/4",
		"64:ff9b::/96",
		"64:ff9b:1::/48",
		"2001:db8::/32",
		"fec0::/10",
	}
	for _, cidr := range blocked {
		if netip.MustParsePrefix(cidr).Contains(addr) {
			return true
		}
	}
	return false
}
