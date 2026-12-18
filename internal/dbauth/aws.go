// Package dbauth gets the password of the database from somewhere else than its
// URL.
package dbauth

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/rds/auth"
)

// Tokens gives the password of a new connection to the database.
type Tokens func(ctx context.Context, host string, port uint16, user string) (string, error)

// AWSIAM returns the tokens of IAM database authentication, for Amazon RDS and
// Aurora. Each one is signed here with the credentials of the pod (IRSA, EKS Pod
// Identity, the role of the node...) and is good for 15 minutes: there is no
// password to keep. Only the credentials are fetched, and renewed, over the
// network. warn tells, once, what RDS is likely to refuse.
func AWSIAM(ctx context.Context, warn func(msg string, args ...any)) (Tokens, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("AWS configuration: %w", err)
	}
	return awsTokens(cfg.Credentials, cfg.Region, warn), nil
}

func awsTokens(creds aws.CredentialsProvider, region string, warn func(msg string, args ...any)) Tokens {
	var alias sync.Once
	return func(ctx context.Context, host string, port uint16, user string) (string, error) {
		// The region of the instance, which may not be the one of the pod.
		there := rdsRegion(host)
		if there == "" && warn != nil {
			alias.Do(func() {
				warn("the host of the database does not look like an endpoint of RDS: a token is made for that name, and RDS refuses the ones made for an alias of its endpoint", "host", host)
			})
		}
		region := cmp.Or(there, region)
		if region == "" {
			return "", fmt.Errorf("no AWS region: %s is not the endpoint of an RDS instance, cluster or proxy, and AWS_REGION is not set", host)
		}
		token, err := auth.BuildAuthToken(ctx, net.JoinHostPort(host, strconv.Itoa(int(port))), region, user, creds)
		if err != nil {
			return "", fmt.Errorf("AWS IAM: %w", err)
		}
		return token, nil
	}
}

var awsRegion = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`)

// rdsRegion reads the region in an RDS endpoint: db.abc.eu-west-3.rds.amazonaws.com,
// or db.abc.rds.cn-north-1.amazonaws.com.cn in China. "" for any other host.
func rdsRegion(host string) string {
	labels := strings.Split(strings.ToLower(strings.TrimSuffix(host, ".")), ".")
	n := len(labels)
	if n > 0 && labels[n-1] == "cn" {
		n--
	}
	if n < 5 || labels[n-1] != "com" || labels[n-2] != "amazonaws" {
		return ""
	}
	// Read from the end: what comes before is named by the user, rds included.
	switch a, b := labels[n-4], labels[n-3]; {
	case b == "rds" && awsRegion.MatchString(a):
		return a
	case a == "rds" && awsRegion.MatchString(b):
		return b
	}
	return ""
}
