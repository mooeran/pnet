package webui

import (
	"bytes"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func TestSanitizeDownloadName(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"pnet", "pnet"},
		{"pnet.exe", "pnet.exe"},
		{"../../etc/passwd", "etcpasswd"},
		{"pnet\r\nX-Injected: 1", "pnetX-Injected1"},
		{"", "pnet"},
		{"...", "pnet"},
		{strings.Repeat("a", 129), "pnet"},
	}
	for _, tc := range cases {
		if got := sanitizeDownloadName(tc.in); got != tc.want {
			t.Errorf("sanitizeDownloadName(%q)=%q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDownloadCurrentExecutable(t *testing.T) {
	srv, _, password, token := newTestServer(t)
	h := srv.Handler()

	unauth := doReq(t, h, http.MethodGet, "/api/v1/binary", nil, nil, nil)
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status=%d body=%s", unauth.Code, unauth.Body.String())
	}

	f, err := openCurrentExecutable()
	if err != nil {
		t.Fatal(err)
	}
	want, err := io.ReadAll(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(want) == 0 {
		t.Fatal("current executable is empty")
	}
	name := executableDownloadName()

	rr := doReq(t, h, http.MethodGet, "/api/v1/binary", nil, map[string]string{
		"Authorization": "Bearer " + token,
	}, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("download status=%d body=%s", rr.Code, rr.Body.String())
	}
	if rr.Header().Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("content-type=%q", rr.Header().Get("Content-Type"))
	}
	if got := rr.Header().Get("Content-Disposition"); got != `attachment; filename="`+name+`"` {
		t.Fatalf("content-disposition=%q", got)
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("cache-control=%q", rr.Header().Get("Cache-Control"))
	}
	if !bytes.Equal(rr.Body.Bytes(), want) {
		t.Fatalf("body len=%d, executable len=%d", rr.Body.Len(), len(want))
	}

	head := doReq(t, h, http.MethodHead, "/api/v1/binary", nil, map[string]string{
		"Authorization": "Bearer " + token,
	}, nil)
	if head.Code != http.StatusOK || head.Body.Len() != 0 {
		t.Fatalf("HEAD status=%d bodyLen=%d", head.Code, head.Body.Len())
	}
	if head.Header().Get("Content-Length") != strconv.Itoa(len(want)) {
		t.Fatalf("HEAD content-length=%q, want %d", head.Header().Get("Content-Length"), len(want))
	}

	partial := doReq(t, h, http.MethodGet, "/api/v1/binary", nil, map[string]string{
		"Authorization": "Bearer " + token,
		"Range":         "bytes=0-3",
	}, nil)
	if partial.Code != http.StatusPartialContent {
		t.Fatalf("range status=%d body=%s", partial.Code, partial.Body.String())
	}
	if !bytes.Equal(partial.Body.Bytes(), want[:4]) {
		t.Fatalf("range body=%q", partial.Body.Bytes())
	}

	cookies := loginCookie(t, srv, password)
	viaCookie := doReq(t, h, http.MethodGet, "/api/v1/binary", nil, nil, cookies)
	if viaCookie.Code != http.StatusOK || !bytes.Equal(viaCookie.Body.Bytes(), want) {
		t.Fatalf("cookie download status=%d len=%d", viaCookie.Code, viaCookie.Body.Len())
	}
}
