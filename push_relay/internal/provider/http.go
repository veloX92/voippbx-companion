package provider

import (
	"io"
	"net/http"
	"time"
)

// NewClient keeps a bounded pool across bursts while preserving HTTP/2 and
// the default transport's proxy, dial and TLS settings.
func NewClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConnsPerHost = 512
	transport.MaxIdleConns = 1024
	transport.IdleConnTimeout = 30 * time.Second
	return &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Finish allows reuse for small provider responses without draining an
// arbitrarily large body. The client timeout bounds the read.
func Finish(body io.ReadCloser) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 8192))
	body.Close()
}
