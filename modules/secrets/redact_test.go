package secrets

import (
	"strings"
	"testing"
)

func TestTextRedactsCommonCredentialShapesAndKeepsProse(t *testing.T) {
	input := "Authorization: Bearer abc.def.ghi\nCookie: sid=session-value\nGET /x?access_token=query-token&client_secret=query-secret\n{\"password\":\"json-password\",\"secret\":\"json-secret\",\"name\":\"secret marker\"} password=inline-password client_secret=inline-secret"
	out := Text(input)
	for _, exposed := range []string{"abc.def.ghi", "sid=session-value", "query-token", "query-secret", "json-password", "json-secret", "inline-password", "inline-secret"} {
		if strings.Contains(out, exposed) {
			t.Errorf("credential %q remained in %q", exposed, out)
		}
	}
	if !strings.Contains(out, "secret marker") || !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("redaction unexpectedly removed safe prose or marker: %q", out)
	}
}
