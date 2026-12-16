package api

import (
	"cmp"
	"net/http"
	"strings"
	"time"
)

// Bounds on what one connection can hold. The stream is the only long-lived
// response: it has no overall deadline, only one per write.
const (
	headerTimeout  = 10 * time.Second
	readTimeout    = 30 * time.Second
	WriteTimeout   = time.Minute
	idleTimeout    = 2 * time.Minute // longer than the usual keep-alive of a reverse proxy (Traefik: 90 s)
	maxHeaderBytes = 64 << 10        // cookies and the signed assertion of an identity-aware proxy
)

// NewHTTPServer returns a server for either port. It sets no write timeout,
// which would end the stream: harden does, for every other response.
func NewHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: headerTimeout, ReadTimeout: readTimeout, IdleTimeout: idleTimeout, MaxHeaderBytes: maxHeaderBytes}
}

const contentSecurityPolicy = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; connect-src 'self'; " +
	"object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

func (s *Server) writeDeadline() time.Time {
	return time.Now().Add(cmp.Or(s.writeTimeout, WriteTimeout))
}

// harden adds the security headers and the write deadline of every response.
func (s *Server) harden(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		if strings.HasPrefix(s.PublicURL, "https://") {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		_ = http.NewResponseController(w).SetWriteDeadline(s.writeDeadline())
		next.ServeHTTP(w, r)
	})
}
