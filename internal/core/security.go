package core

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

var (
	reURLCreds   = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@`)
	reBearer     = regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._\-]+`)
	reQueryToken = regexp.MustCompile(`(?i)((?:token|key|identifier_token|device|deviceid|api_key|apikey|password|pass)=)[^&\s;"']+`)
	reHeaderKey  = regexp.MustCompile(`(?i)((?:x-api-key|authorization|proxy-authorization|cookie):\s*)[^\r\n]+`)
)

// Redact strips proxy credentials, bearer tokens, API keys, and query tokens from logs/output.
func Redact(s string) string {
	if s == "" {
		return ""
	}
	s = reURLCreds.ReplaceAllString(s, "${1}***:***@")
	s = reBearer.ReplaceAllString(s, "${1}***")
	s = reQueryToken.ReplaceAllString(s, "${1}***")
	s = reHeaderKey.ReplaceAllString(s, "${1}***")
	return s
}

// SafeDisplayProxy returns a credential-free representation of a proxy config.
func (p *ProxyConfig) SafeDisplayProxy() string {
	if p == nil {
		return ""
	}
	return fmt.Sprintf("%s://%s:%d", p.Protocol, p.Host, p.Port)
}

// LoadProxyConfig resolves proxy configuration in priority order:
//  1. --proxy-file (first non-empty, non-comment line) — safest, invisible to ps
//  2. --proxy / -x / --socks5 flag (warns if inline password is present)
//  3. VELOX_PROXY environment variable (optionally paired with VELOX_PROXY_USER / VELOX_PROXY_PASS)
func LoadProxyConfig(flagVal, proxyFile string, localDNS bool) (cfg *ProxyConfig, inlineCredWarn bool, err error) {
	raw := strings.TrimSpace(flagVal)
	fromFlag := raw != ""

	if proxyFile != "" {
		data, err := os.ReadFile(proxyFile)
		if err != nil {
			return nil, false, fmt.Errorf("failed to read proxy file %q: %w", proxyFile, err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			l := strings.TrimSpace(line)
			if l != "" && !strings.HasPrefix(l, "#") {
				raw = l
				fromFlag = false
				break
			}
		}
		if raw == "" {
			return nil, false, fmt.Errorf("proxy file %q contains no proxy URL", proxyFile)
		}
	} else if raw == "" {
		raw = strings.TrimSpace(os.Getenv("VELOX_PROXY"))
	}

	if raw == "" {
		return nil, false, nil
	}

	cfg, err = ParseProxyURL(raw, localDNS)
	if err != nil {
		return nil, false, fmt.Errorf("%s", Redact(err.Error()))
	}

	if fromFlag && cfg.HasAuth && cfg.Password != "" {
		inlineCredWarn = true
	}

	// Allow env-based credentials without putting them in CLI flags or URL strings.
	if !cfg.HasAuth {
		envUser := os.Getenv("VELOX_PROXY_USER")
		envPass := os.Getenv("VELOX_PROXY_PASS")
		if envUser != "" || envPass != "" {
			cfg.HasAuth = true
			cfg.Username = envUser
			cfg.Password = envPass
		}
	}
	return cfg, inlineCredWarn, nil
}
