package providers

import (
	"fmt"
	"strings"

	"github.com/VeloxSpace/VeloxUnlock/internal/core"
)

// ValidPresets lists every accepted preset name (order preserved for error messages).
var ValidPresets = []string{"all", "quick", "ai", "media", "global", "globe", "0", "asia", "apac", "jp", "tw", "hk", "kr", "ip"}

// AllProbes returns all 78 platform probes (excluding the egress IP/WARP audit).
func AllProbes() []core.Probe {
	out := make([]core.Probe, 0, 78)
	out = append(out, aiProbes()...)
	out = append(out, extraAIProbes()...)
	out = append(out, globalProbes()...)
	out = append(out, extraGlobalProbes()...)
	out = append(out, apacProbes()...)
	out = append(out, extraAsiaProbes()...)
	return out
}

// SelectProbes validates and filters probes by comma-separated presets.
// Any invalid token (including inside combinations like "ai,bogus") returns an error listing valid values.
func SelectProbes(preset string) ([]core.Probe, error) {
	all := AllProbes()
	raw := strings.Split(strings.ToLower(strings.TrimSpace(preset)), ",")
	var tokens []string
	for _, t := range raw {
		if tt := strings.TrimSpace(t); tt != "" {
			tokens = append(tokens, tt)
		}
	}
	if len(tokens) == 0 {
		return nil, fmt.Errorf("empty preset (valid values: %s)", strings.Join(ValidPresets, ", "))
	}

	validSet := make(map[string]bool, len(ValidPresets))
	for _, v := range ValidPresets {
		validSet[v] = true
	}
	for _, t := range tokens {
		if !validSet[t] {
			return nil, fmt.Errorf("invalid preset %q (valid values: %s)", t, strings.Join(ValidPresets, ", "))
		}
	}

	for _, t := range tokens {
		if t == "all" {
			return all, nil
		}
		if t == "ip" && len(tokens) == 1 {
			return nil, nil
		}
	}

	picked := make(map[string]bool)
	var out []core.Probe
	add := func(p core.Probe) {
		if !picked[p.ID] {
			picked[p.ID] = true
			out = append(out, p)
		}
	}
	for _, t := range tokens {
		for _, p := range all {
			switch t {
			case "quick":
				if p.Quick {
					add(p)
				}
			case "ai":
				if p.Group == "ai" {
					add(p)
				}
			case "media":
				if p.Group == "global" || p.Group == "asia" {
					add(p)
				}
			case "global", "globe", "0":
				if p.Group == "global" {
					add(p)
				}
			case "asia", "apac":
				if p.Group == "asia" {
					add(p)
				}
			case "jp", "tw", "hk", "kr":
				if p.SubGroup == t {
					add(p)
				}
			}
		}
	}
	return out, nil
}
