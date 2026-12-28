package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// PrepareDockerConfig writes the config.json syft uses to pull images: the
// shared cluster pull secret (a .dockerconfigjson, e.g. ghcr.io credentials)
// plus the ECR credential helper for the given registries, so ECR access uses
// the pod's IAM role. It returns the directory to use as DOCKER_CONFIG.
func PrepareDockerConfig(pullSecret string, ecrRegistries []string, dir string) (string, error) {
	cfg := map[string]any{}
	if pullSecret != "" {
		data, err := os.ReadFile(pullSecret)
		if err != nil {
			return "", fmt.Errorf("pull secret: %w", err)
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			return "", fmt.Errorf("pull secret %s: %w", pullSecret, err)
		}
	}
	if len(ecrRegistries) > 0 {
		helpers, _ := cfg["credHelpers"].(map[string]any)
		if helpers == nil {
			helpers = map[string]any{}
		}
		for _, r := range ecrRegistries {
			helpers[r] = "ecr-login"
		}
		cfg["credHelpers"] = helpers
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, os.WriteFile(filepath.Join(dir, "config.json"), data, 0o600)
}

const ecrHelper = "docker-credential-ecr-login"

// ecrLogin asks the ECR credential helper for the login of a registry, as syft
// would when the docker config names it for that one, and gives it to syft in its
// environment. The helper then talks to AWS (its credentials, STS, ECR) as paindash
// does, and syft, which parses the images, never holds the role of the pod.
func ecrLogin(ctx context.Context, registry string) (env []string, err error) {
	if !usesECR(registry) {
		return nil, nil
	}
	cmd := exec.CommandContext(ctx, ecrHelper, "get")
	cmd.Env = append(scannerEnv(os.Environ()), awsVars(os.Environ())...)
	cmd.Stdin = strings.NewReader(registry)
	stdout, stderr := capped{max: 1 << 20}, lastBytes{}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		// A helper says on its output what went wrong.
		said := strings.TrimSpace(string(stderr.buf) + "\n" + stdout.buf.String())
		return nil, &cmdError{ecrHelper, "get", err, Redact(said)}
	}
	var login struct{ Username, Secret string }
	if err := json.Unmarshal(stdout.buf.Bytes(), &login); err != nil || login.Username == "" || login.Secret == "" {
		return nil, fmt.Errorf("%s get: no login for %s", ecrHelper, registry)
	}
	return []string{
		"SYFT_REGISTRY_AUTH_AUTHORITY=" + registry,
		"SYFT_REGISTRY_AUTH_USERNAME=" + login.Username,
		"SYFT_REGISTRY_AUTH_PASSWORD=" + login.Secret,
		"SYFT_REGISTRY_AUTH_TOKEN=",
	}, nil
}

// usesECR tells whether the docker config names the ECR helper for a registry.
func usesECR(registry string) bool {
	dir := os.Getenv("DOCKER_CONFIG")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return false
		}
		dir = filepath.Join(home, ".docker")
	}
	data, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return false
	}
	var cfg struct {
		CredsStore  string
		CredHelpers map[string]string
	}
	if json.Unmarshal(data, &cfg) != nil {
		return false // syft says what is wrong with it
	}
	if helper, ok := cfg.CredHelpers[registry]; ok {
		return helper == "ecr-login"
	}
	return cfg.CredsStore == "ecr-login" && (ecrHost.MatchString(registry) || registry == "public.ecr.aws")
}
