package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHTTPClientTimesOutWaitingForResponseHeaders(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-release
	}))
	defer func() {
		close(release)
		server.Close()
	}()

	client := NewHTTPClientWithTimeout("token", 25*time.Millisecond)
	if client.Timeout != 25*time.Millisecond {
		t.Fatalf("whole-request timeout = %v", client.Timeout)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	req.RequestURI = ""
	if _, err := client.Do(req); err == nil {
		t.Fatal("request unexpectedly waited without a response-header timeout")
	}
}
