package webresearch

import (
	"context"
	"net"
	"testing"
)

func TestValidatePublicURL_BlocksLocalAndPrivate(t *testing.T) {
	v := DestinationValidator{}
	tests := []string{
		"http://127.0.0.1/",
		"http://localhost/",
		"http://[::1]/",
		"http://10.0.0.1/",
		"http://192.168.1.2/",
		"http://172.16.0.1/",
		"http://169.254.169.254/latest/meta-data/",
		"http://169.254.1.1/",
		"http://foo.localhost/",
		"http://service.internal/",
	}
	for _, u := range tests {
		_, err := v.ValidatePublicURL(context.Background(), u)
		if err == nil {
			t.Fatalf("expected block for %s", u)
		}
	}
}

func TestValidatePublicURL_BlocksBadSchemeAndHost(t *testing.T) {
	v := DestinationValidator{}
	tests := []string{"file:///etc/passwd", "gopher://example.com/", "ftp://example.com/", "https://"}
	for _, u := range tests {
		_, err := v.ValidatePublicURL(context.Background(), u)
		if err == nil {
			t.Fatalf("expected block for %s", u)
		}
	}
}

func TestValidatePublicURL_AllowsPublicIPLiteral(t *testing.T) {
	v := DestinationValidator{}
	res, err := v.ValidatePublicURL(context.Background(), "https://8.8.8.8/docs")
	if err != nil {
		t.Fatalf("expected allow: %v", err)
	}
	if !res.Allowed || len(res.ResolvedIPs) != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestValidatePublicURL_BlocksResolvedPrivateIP(t *testing.T) {
	v := DestinationValidator{LookupIP: func(ctx context.Context, network, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34"), net.ParseIP("127.0.0.1")}, nil
	}}
	_, err := v.ValidatePublicURL(context.Background(), "https://example.com/")
	if err == nil {
		t.Fatalf("expected block when any resolved IP is private")
	}
}
