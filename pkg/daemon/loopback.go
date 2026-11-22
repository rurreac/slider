package daemon

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"strings"
)

// StartLoopback serves the page and its API on 127.0.0.1 (main.go says why
// Windows needs it) and returns the function that turns a page path into the
// URL a window opens. Nothing else on the machine may use the API: every
// request must carry a token minted for this run, handed to our own windows
// in their first URL and kept from then on in an HttpOnly cookie.
func StartLoopback(h http.Handler) (func(path string) string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(raw)
	go func() { _ = http.Serve(ln, tokenGate(token, h)) }()
	base := "http://" + ln.Addr().String()
	return func(path string) string {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		return base + path + sep + "t=" + token
	}, nil
}

const tokenCookie = "slider_session"

// tokenGate admits a request that presents the token as the "t" query
// parameter (and sets the cookie for the rest of the session) or in the
// cookie, and refuses everything else.
func tokenGate(token string, next http.Handler) http.Handler {
	ok := func(v string) bool { return subtle.ConstantTimeCompare([]byte(v), []byte(token)) == 1 }
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ok(r.URL.Query().Get("t")) {
			http.SetCookie(w, &http.Cookie{Name: tokenCookie, Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
		} else if c, err := r.Cookie(tokenCookie); err != nil || !ok(c.Value) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
