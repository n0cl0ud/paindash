package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// API prints the answer of a GET on /api/v1, with the sign-in of the agent: a
// script gets the JSON without handling a token. ref is a path under /api/v1,
// with its query: fix-tasks?env=prod, or /api/v1/fix-tasks?env=prod. The texts
// are made words, as for the tools: a script often ends in front of a model.
// Not when raw.
func API(ctx context.Context, ref string, raw bool, w io.Writer) error {
	p, err := apiPath(ref)
	if err != nil {
		return err
	}
	var answer json.RawMessage
	if err := get(ctx, p, nil, &answer); err != nil {
		return err
	}
	if !raw {
		answer = words(answer)
	}
	_, err = fmt.Fprintf(w, "%s\n", answer)
	return err
}

var (
	link   = regexp.MustCompile(`^https?://[A-Za-z0-9._/@+:~=?&#%,-]{1,500}$`)
	cursor = regexp.MustCompile(`^[A-Za-z0-9_-]{1,1000}$`)
)

// words makes a word of every text of a JSON document, keys included, and
// leaves the rest of it as it is. What paindash writes itself stays: a prompt,
// whose texts are words already, a cursor, and the links that are ones.
func words(doc []byte) []byte {
	out := make([]byte, 0, len(doc))
	depth, key := 0, "" // key: the one whose value comes next
	for i := 0; i < len(doc); {
		if c := doc[i]; c != '"' {
			switch c {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
			if !strings.ContainsRune(": \t\r\n", rune(c)) {
				key = ""
			}
			out = append(out, c)
			i++
			continue
		}
		end := i + 1
		for ; doc[end] != '"'; end++ {
			if doc[end] == '\\' {
				end++
			}
		}
		literal, rest := doc[i:end+1], bytes.TrimLeft(doc[end+1:], " \t\r\n")
		i = end + 1
		var s string
		_ = json.Unmarshal(literal, &s) // the document was read once: it is JSON
		kept := depth == 1 && (key == "prompt" || key == "next" && cursor.MatchString(s)) || key == "url" && link.MatchString(s)
		if len(rest) > 0 && rest[0] == ':' {
			key = s
		}
		if !kept {
			var x word
			_ = x.UnmarshalText([]byte(s))
			literal, _ = json.Marshal(x)
		}
		out = append(out, literal...)
	}
	return out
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
