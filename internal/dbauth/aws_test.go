package dbauth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

type staticCreds aws.Credentials

func (c staticCreds) Retrieve(context.Context) (aws.Credentials, error) {
	if c.AccessKeyID == "" {
		return aws.Credentials{}, errors.New("no role for this pod")
	}
	return aws.Credentials(c), nil
}

// verify checks a token the way RDS does: a URL without its scheme, signed
// (SigV4, service rds-db) for one endpoint, one user and one region.
func verify(t *testing.T, token, secret string) (endpoint, region string, q url.Values) {
	t.Helper()
	u, err := url.Parse("https://" + token)
	if err != nil || u.Path != "" {
		t.Fatalf("not a token: %q %v", token, err)
	}
	q = u.Query()
	scope := strings.Split(q.Get("X-Amz-Credential"), "/") // key/date/region/service/aws4_request
	if len(scope) != 5 || scope[3] != "rds-db" || scope[4] != "aws4_request" || q.Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" || q.Get("X-Amz-SignedHeaders") != "host" {
		t.Fatalf("scope %v in %s", scope, token)
	}
	var pairs []string
	for k, vs := range q {
		if k != "X-Amz-Signature" {
			pairs = append(pairs, uriEncode(k)+"="+uriEncode(vs[0]))
		}
	}
	slices.Sort(pairs)
	request := strings.Join([]string{"GET", "/", strings.Join(pairs, "&"), "host:" + u.Host, "", "host",
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}, "\n")
	sum := sha256.Sum256([]byte(request))
	toSign := strings.Join([]string{"AWS4-HMAC-SHA256", q.Get("X-Amz-Date"), strings.Join(scope[1:], "/"), hex.EncodeToString(sum[:])}, "\n")
	key := []byte("AWS4" + secret)
	for _, part := range append(scope[1:], toSign) {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(part))
		key = mac.Sum(nil)
	}
	if got := hex.EncodeToString(key); got != q.Get("X-Amz-Signature") {
		t.Errorf("signature %s, want %s: RDS would refuse %s", q.Get("X-Amz-Signature"), got, token)
	}
	return u.Host, scope[2], q
}

// uriEncode is the encoding of SigV4: everything but unreserved characters.
func uriEncode(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-_.~", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func TestAWSTokens(t *testing.T) {
	const secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	ctx := context.Background()
	for name, tc := range map[string]struct {
		creds                staticCreds
		host, user, fallback string
		region               string // "" when refused
	}{
		"instance":                    {staticCreds{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: secret}, "db.abcdefgh.eu-west-3.rds.amazonaws.com", "paindash", "", "eu-west-3"},
		"the region of the instance":  {staticCreds{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: secret}, "db.cluster-abc.us-east-1.rds.amazonaws.com", "paindash", "eu-west-3", "us-east-1"},
		"temporary credentials":       {staticCreds{AccessKeyID: "ASIAEXAMPLE", SecretAccessKey: secret, SessionToken: "FwoGZXIvYXdzE+/session=="}, "db.abcdefgh.eu-west-3.rds.amazonaws.com", "paindash", "", "eu-west-3"},
		"a name to escape":            {staticCreds{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: secret}, "p.proxy-abc.eu-west-3.rds.amazonaws.com", "pain dash@corp", "", "eu-west-3"},
		"another host, with a region": {staticCreds{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: secret}, "db.internal.example.com", "paindash", "eu-central-1", "eu-central-1"},
		"another host, without":       {staticCreds{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: secret}, "db.internal.example.com", "paindash", "", ""},
		"no credentials":              {staticCreds{}, "db.abcdefgh.eu-west-3.rds.amazonaws.com", "paindash", "", ""},
	} {
		warned := 0
		tokens := awsTokens(tc.creds, tc.fallback, func(string, ...any) { warned++ })
		token, err := tokens(ctx, tc.host, 5432, tc.user)
		_, _ = tokens(ctx, tc.host, 5432, tc.user)
		if alias := rdsRegion(tc.host) == ""; warned > 1 || (warned == 1) != alias {
			t.Errorf("%s: %d warnings about the host", name, warned)
		}
		if tc.region == "" {
			if err == nil || token != "" {
				t.Errorf("%s: token %q, %v", name, token, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		endpoint, region, q := verify(t, token, secret)
		if endpoint != tc.host+":5432" || region != tc.region || q.Get("DBUser") != tc.user || q.Get("Action") != "connect" || q.Get("X-Amz-Expires") != "900" {
			t.Errorf("%s: for %s in %s: %v", name, endpoint, region, q)
		}
		if q.Get("X-Amz-Security-Token") != tc.creds.SessionToken {
			t.Errorf("%s: session token %q", name, q.Get("X-Amz-Security-Token"))
		}
		if at, err := time.Parse("20060102T150405Z", q.Get("X-Amz-Date")); err != nil || time.Since(at) > time.Minute || time.Since(at) < -time.Minute {
			t.Errorf("%s: made at %v (%v)", name, at, err)
		}
		if strings.Contains(token, secret) {
			t.Errorf("%s: the secret key is in the token", name)
		}
	}
}

func TestAWSTokensWithoutWarnings(t *testing.T) {
	creds := staticCreds{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret"}
	if _, err := awsTokens(creds, "eu-west-3", nil)(context.Background(), "db.internal.example.com", 5432, "paindash"); err != nil {
		t.Error(err)
	}
}

func TestRDSRegion(t *testing.T) {
	for host, want := range map[string]string{
		"db.abcdefgh.eu-west-3.rds.amazonaws.com":              "eu-west-3",
		"DB.ABCDEFGH.EU-WEST-3.RDS.AMAZONAWS.COM.":             "eu-west-3",
		"c.cluster-ro-abc.ap-southeast-2.rds.amazonaws.com":    "ap-southeast-2",
		"p.proxy-abc.us-gov-west-1.rds.amazonaws.com":          "us-gov-west-1",
		"db.abcdefgh.rds.cn-north-1.amazonaws.com.cn":          "cn-north-1",
		"rds.abcdefgh.eu-west-3.rds.amazonaws.com":             "eu-west-3", // an instance named rds
		"rds.cluster-abc.rds.cn-northwest-1.amazonaws.com.cn":  "cn-northwest-1",
		"us-east-1.abcdefgh.eu-west-3.rds.amazonaws.com":       "eu-west-3", // or after another region
		"db.eu-west-3.rds.vpce.amazonaws.com":                  "",
		"db.abcdefgh.eu-west-3.rds.example.com":                "",
		"db.abcdefgh.eu-west-3.rds.amazonaws.org":              "",
		"rds.eu-west-3.amazonaws.com":                          "", // the API of RDS, not a database
		"db.abcdefgh.eu-west-3.rds.amazonaws.com.evil.example": "",
		"eu-west-3.rds.amazonaws.com.example.com":              "",
		"rds.amazonaws.com":                                    "",
		"db.abcdefgh.rds.amazonaws.com":                        "",
		"s3.eu-west-3.amazonaws.com":                           "",
		"db.internal.example.com":                              "",
		"10.0.0.12":                                            "",
		"":                                                     "",
	} {
		if got := rdsRegion(host); got != want {
			t.Errorf("%q: %q, want %q", host, got, want)
		}
	}
}
