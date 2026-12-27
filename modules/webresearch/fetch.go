package webresearch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

type FetchRequest struct {
	URL       string
	QueryID   string
	HitID     string
	MaxBytes  int64
	Timeout   time.Duration
	UserAgent string
}

type Fetcher struct {
	Safety    SafetyConfig
	Validator DestinationValidator
	Client    *http.Client
}

func NewFetcher(cfg SafetyConfig) *Fetcher {
	cfg = cfg.withDefaults()
	f := &Fetcher{Safety: cfg, Validator: DestinationValidator{AllowPrivateNetworks: cfg.AllowPrivateNetworks}}
	transport := &http.Transport{
		Proxy:                 nil, // no ambient proxy; keeps behavior explicit
		DialContext:           f.dialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: cfg.Timeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
	f.Client = &http.Client{Transport: transport, Timeout: cfg.Timeout}
	f.Client.CheckRedirect = f.checkRedirect
	return f
}

func (f *Fetcher) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= f.Safety.MaxRedirects {
		return fmt.Errorf("too many redirects")
	}
	_, err := f.Validator.ValidatePublicURL(req.Context(), req.URL.String())
	if err != nil {
		return fmt.Errorf("redirect blocked: %w", err)
	}
	return nil
}

func (f *Fetcher) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	// Validate again at dial time (DNS rebinding defense).
	res, err := f.validateHost(ctx, host, port)
	if err != nil {
		return nil, err
	}
	ips := res.ResolvedIPs
	if len(ips) == 0 {
		return nil, errors.New("no validated addresses")
	}
	var lastErr error
	d := &net.Dialer{Timeout: f.Safety.Timeout}
	for _, ip := range ips {
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no dialable address")
	}
	return nil, lastErr
}

func (f *Fetcher) validateHost(ctx context.Context, host, port string) (ValidationResult, error) {
	// Reuse ValidatePublicURL logic by constructing a URL.
	return f.Validator.ValidatePublicURL(ctx, "https://"+net.JoinHostPort(host, port))
}

func (f *Fetcher) Fetch(ctx context.Context, req FetchRequest) (Document, error) {
	cfg := f.Safety.withDefaults()
	if req.MaxBytes > 0 {
		cfg.MaxBodyBytes = req.MaxBytes
	}
	timeout := cfg.Timeout
	if req.Timeout > 0 {
		timeout = req.Timeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rawURL := strings.TrimSpace(req.URL)
	res, err := f.Validator.ValidatePublicURL(ctx, rawURL)
	doc := Document{
		ID:              newID("doc"),
		QueryID:         req.QueryID,
		HitID:           req.HitID,
		URL:             rawURL,
		RetrievedAt:     time.Now().UTC(),
		RetrievalStatus: RetrievalFailed,
	}
	if err != nil {
		doc.Error = err.Error()
		doc.RetrievalStatus = RetrievalBlocked
		if res.Reason != "" {
			doc.Error = res.Reason + ": " + err.Error()
		}
		return doc, err
	}
	doc.Domain = res.Host

	u, err := url.Parse(rawURL)
	if err != nil {
		doc.Error = err.Error()
		return doc, err
	}
	scheme := strings.ToLower(u.Scheme)
	if !schemeAllowed(scheme, cfg.AllowedSchemes) {
		doc.RetrievalStatus = RetrievalBlocked
		doc.Error = "blocked_scheme"
		return doc, fmt.Errorf("scheme %q not allowed", scheme)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		doc.Error = err.Error()
		return doc, err
	}
	ua := req.UserAgent
	if ua == "" {
		ua = "OSM-WebResearch/1.0"
	}
	httpReq.Header.Set("User-Agent", ua)
	httpReq.Header.Set("Accept", "text/html,application/json,text/plain,text/markdown,application/xml,text/xml;q=0.9,*/*;q=0.1")

	resp, err := f.Client.Do(httpReq)
	if err != nil {
		doc.Error = err.Error()
		// redirect block errors come through here
		if strings.Contains(err.Error(), "redirect blocked") || strings.Contains(err.Error(), "too many redirects") {
			doc.RetrievalStatus = RetrievalBlocked
		}
		return doc, err
	}
	defer resp.Body.Close()

	doc.StatusCode = resp.StatusCode
	doc.FinalURL = resp.Request.URL.String()
	doc.Domain = resp.Request.URL.Hostname()
	doc.ContentType = strings.TrimSpace(resp.Header.Get("Content-Type"))

	ct := normalizeContentType(doc.ContentType)
	if !contentTypeAllowed(ct) {
		doc.RetrievalStatus = RetrievalBlocked
		doc.Error = "unsupported_content_type"
		// read small amount to allow connection reuse? not necessary; just close.
		return doc, fmt.Errorf("unsupported content type %q", doc.ContentType)
	}

	limited := io.LimitReader(resp.Body, cfg.MaxBodyBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		doc.Error = err.Error()
		return doc, err
	}
	if int64(len(body)) > cfg.MaxBodyBytes {
		body = body[:cfg.MaxBodyBytes]
		doc.Truncated = true
	}
	sum := sha256.Sum256(body)
	doc.BodyHash = hex.EncodeToString(sum[:])
	doc.ExtractedText = string(body) // raw for now; Phase 2 adds extraction
	doc.RetrievalStatus = RetrievalFull
	if doc.Truncated {
		doc.RetrievalStatus = RetrievalPartial
	}
	if resp.StatusCode >= 400 {
		// Still return content for analysis, but mark as failed retrieval.
		doc.RetrievalStatus = RetrievalFailed
		doc.Error = fmt.Sprintf("http_status_%d", resp.StatusCode)
	}
	return doc, nil
}

func schemeAllowed(scheme string, allowed []string) bool {
	for _, a := range allowed {
		if strings.EqualFold(a, scheme) {
			return true
		}
	}
	return false
}

func normalizeContentType(v string) string {
	v = strings.TrimSpace(strings.ToLower(v))
	if v == "" {
		return ""
	}
	if i := strings.Index(v, ";"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	return v
}

func contentTypeAllowed(ct string) bool {
	if ct == "" {
		return true // allow; extraction will treat as text cautiously
	}
	switch ct {
	case "text/html", "application/xhtml+xml", "text/plain", "text/markdown", "application/json", "application/xml", "text/xml", "application/atom+xml", "application/rss+xml":
		return true
	default:
		// allow json with charset already stripped; also +json/+xml types
		return strings.HasSuffix(ct, "+json") || strings.HasSuffix(ct, "+xml")
	}
}

var idCounter atomic.Uint64

func newID(prefix string) string {
	n := idCounter.Add(1)
	return fmt.Sprintf("%s-%d-%d", prefix, time.Now().UTC().UnixNano(), n)
}
