package auth

import (
	"cmp"
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

const header = "X-Pomerium-Jwt-Assertion"

// Pomerium enforces the access policy; paindash still verifies the signed
// X-Pomerium-Jwt-Assertion header so that a request reaching the pod without
// going through Pomerium (port-forward, another pod) is rejected.
type Pomerium struct {
	verifier *oidc.IDTokenVerifier
	policy   Policy
	log      *slog.Logger
}

// NewPomerium verifies tokens against the JWKS of Pomerium (served at
// https://<route or authenticate host>/.well-known/pomerium/jwks.json).
// audience is the route host, e.g. "paindash.example.com". issuer may be
// empty to skip the issuer check, with a warning. policy.Allowed, when set, is
// an extra app-side check on the "groups" claim.
func NewPomerium(ctx context.Context, jwksURL, audience, issuer string, policy Policy, log *slog.Logger) *Pomerium {
	if issuer == "" {
		log.Warn("PAINDASH_POMERIUM_ISSUER is not set: assertions are accepted from any issuer whose keys are in the JWKS")
	}
	keys := oidc.NewRemoteKeySet(ctx, jwksURL)
	v := oidc.NewVerifier(issuer, keys, &oidc.Config{
		ClientID:             audience,
		SkipIssuerCheck:      issuer == "",
		SupportedSigningAlgs: []string{oidc.ES256, oidc.RS256},
	})
	return &Pomerium{verifier: v, policy: policy, log: log}
}

func (p *Pomerium) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.Header.Get(header)
		if raw == "" {
			http.Error(w, "missing Pomerium identity", http.StatusUnauthorized)
			return
		}
		tok, err := p.verifier.Verify(r.Context(), raw)
		if err != nil {
			p.log.Warn("rejected Pomerium assertion", "err", err)
			http.Error(w, "invalid Pomerium identity", http.StatusUnauthorized)
			return
		}
		var claims struct {
			Email  string   `json:"email"`
			User   string   `json:"user"`
			Groups []string `json:"groups"`
		}
		if err := tok.Claims(&claims); err != nil {
			http.Error(w, "invalid claims", http.StatusUnauthorized)
			return
		}
		who := cmp.Or(claims.Email, claims.User, tok.Subject)
		if who == "" {
			http.Error(w, "the Pomerium identity names nobody", http.StatusUnauthorized)
			return
		}
		subject := subjectOf("pomerium", cmp.Or(tok.Subject, claims.User, claims.Email))
		if !p.policy.allows(claims.Groups) {
			// Somebody who left their last group takes their API tokens along.
			p.policy.Principals.Refused(r.Context(), subject, p.policy.relevant(claims.Groups), time.Now())
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		p.policy.Principals.Seen(r.Context(), subject, p.policy.relevant(claims.Groups), time.Now())
		next.ServeHTTP(w, r.WithContext(WithUser(r.Context(), p.policy.user(who, subject, claims.Groups))))
	})
}
