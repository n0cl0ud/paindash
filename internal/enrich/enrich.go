// Package enrich fetches exploitability signals: the CISA Known Exploited
// Vulnerabilities catalog and FIRST EPSS scores.
package enrich

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/n0cl0ud/paindash/internal/store"
)

const (
	DefaultKEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultEPSSURL = "https://api.first.org/data/v1/epss"
)

// EPSSBatch is how many CVEs one request to the EPSS API can ask for.
const EPSSBatch = 100

type Client struct {
	KEVURL  string
	EPSSURL string
	HTTP    *http.Client
	MaxBody int64 // of an answer, 32 MB by default (the KEV catalog takes 2)
}

// StatusError is an answer other than 200.
type StatusError struct {
	Host       string
	Code       int
	RetryAfter time.Duration // when the server asks for it
}

func (e *StatusError) Error() string { return fmt.Sprintf("GET %s: HTTP %d", e.Host, e.Code) }

// KEV returns the catalog as CVE ID -> date added (zero when unreadable). A
// catalog without the number of entries that it announces is an error.
func (c *Client) KEV(ctx context.Context) (map[string]time.Time, error) {
	var body struct {
		Count           int `json:"count"`
		Vulnerabilities []struct {
			CVEID     string `json:"cveID"`
			DateAdded string `json:"dateAdded"`
		} `json:"vulnerabilities"`
	}
	if err := c.get(ctx, or(c.KEVURL, DefaultKEVURL), &body); err != nil {
		return nil, fmt.Errorf("kev: %w", err)
	}
	if n := len(body.Vulnerabilities); n == 0 || n != body.Count {
		return nil, fmt.Errorf("kev: %d entries in a catalog of %d", n, body.Count)
	}
	out := make(map[string]time.Time, len(body.Vulnerabilities))
	for _, v := range body.Vulnerabilities {
		t, err := time.Parse(time.DateOnly, v.DateAdded)
		if err != nil {
			t = time.Time{}
		}
		out[v.CVEID] = t
	}
	return out, nil
}

// EPSS returns the scores of EPSSBatch CVEs at most, the ones that have one.
func (c *Client) EPSS(ctx context.Context, cves []string) (map[string]store.EPSS, error) {
	var body struct {
		Data []struct {
			CVE        string `json:"cve"`
			EPSS       string `json:"epss"`
			Percentile string `json:"percentile"`
		} `json:"data"`
	}
	u := or(c.EPSSURL, DefaultEPSSURL) + "?" + url.Values{"cve": {strings.Join(cves, ",")}, "limit": {strconv.Itoa(EPSSBatch)}}.Encode()
	if err := c.get(ctx, u, &body); err != nil {
		return nil, fmt.Errorf("epss: %w", err)
	}
	out := map[string]store.EPSS{}
	for _, d := range body.Data {
		score, err1 := strconv.ParseFloat(d.EPSS, 64)
		pct, err2 := strconv.ParseFloat(d.Percentile, 64)
		if err1 == nil && err2 == nil {
			out[d.CVE] = store.EPSS{Score: score, Percentile: pct}
		}
	}
	return out, nil
}

func (c *Client) get(ctx context.Context, u string, into any) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "paindash")
	client := c.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &StatusError{req.URL.Host, resp.StatusCode, retryAfter(resp.Header.Get("Retry-After"))}
	}
	limit := c.MaxBody
	if limit == 0 {
		limit = 32 << 20
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return err
	}
	if int64(len(body)) > limit {
		return fmt.Errorf("GET %s: more than %d bytes", req.URL.Host, limit)
	}
	return json.Unmarshal(body, into)
}

// retryAfter reads a Retry-After header: seconds, or a date.
func retryAfter(h string) time.Duration {
	if s, err := strconv.Atoi(h); err == nil {
		return time.Duration(max(s, 0)) * time.Second
	}
	if t, err := http.ParseTime(h); err == nil {
		return max(time.Until(t), 0)
	}
	return 0
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
