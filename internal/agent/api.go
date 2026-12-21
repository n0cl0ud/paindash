package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path"
	"strings"
)

// API prints the answer of a GET on /api/v1, with the sign-in of the agent: a
// script gets the JSON without handling a token. ref is a path under /api/v1,
// with its query: fix-tasks?env=prod, or /api/v1/fix-tasks?env=prod.
func API(ctx context.Context, ref string, w io.Writer) error {
	p, err := apiPath(ref)
	if err != nil {
		return err
	}
	var raw json.RawMessage
	if err := get(ctx, p, nil, &raw); err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", raw)
	return err
}

// apiPath is ref as a request of /api/v1, the only place the token goes: never
// another site, nor a path that a proxy would resolve outside /api/v1. A proxy
// routes on the path as it is sent, so that one has the prefix, letter for
// letter; paindash routes on the decoded one, which has no way out of it.
func apiPath(ref string) (string, error) {
	bad := fmt.Errorf("%q is not a path of /api/v1, such as fix-tasks?env=prod", ref)
	u, err := url.Parse(ref)
	if err != nil || u.Scheme != "" || u.Opaque != "" || u.User != nil || u.Host != "" || u.Fragment != "" {
		return "", bad
	}
	p := u.EscapedPath()
	switch {
	case strings.HasPrefix(p, "/"):
	case p == "api/v1" || strings.HasPrefix(p, "api/v1/"):
		p = "/" + p
	default:
		p = "/api/v1/" + p
	}
	plain, err := url.PathUnescape(p)
	if err != nil || !strings.HasPrefix(p, "/api/v1/") || path.Clean(plain) != plain || strings.ContainsFunc(plain, odd) {
		return "", bad
	}
	// Written again: a space, as it was given, would not make a request.
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", fmt.Errorf("%q: its parameters are not ones: %w", ref, err)
	}
	if len(query) > 0 {
		p += "?" + query.Encode()
	}
	return p, nil
}

// odd tells what no path of /api/v1 has, and that a proxy may read otherwise
// than paindash: an escape that is still one once decoded, the parameters of a
// segment, a backslash, a control character.
func odd(r rune) bool {
	return r == '%' || r == ';' || r == '\\' || r < ' ' || r == 0x7f
}
