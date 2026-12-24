package providers

import (
	"strings"

	"github.com/VeloxSpace/VeloxUnlock/internal/core"
)

// AllProbes returns all 58 platform probes (excluding the egress IP/WARP audit).
func AllProbes() []core.Probe {
	out := make([]core.Probe, 0, 58)
	out = append(out, aiProbes()...)
	out = append(out, globalProbes()...)
	out = append(out, apacProbes()...)
	return out
}

// SelectProbes filters probes by comma-separated presets (all, quick, ai, media, global, asia, jp, tw, hk, kr, ip).
func SelectProbes(preset string) []core.Probe {
	all := AllProbes()
	raw := strings.Split(strings.ToLower(strings.TrimSpace(preset)), ",")
	var tokens []string
	for _, t := range raw {
		if tt := strings.TrimSpace(t); tt != "" {
			tokens = append(tokens, tt)
		}
	}
	if len(tokens) == 0 {
		return all
	}
	for _, t := range tokens {
		if t == "all" {
			return all
		}
		if t == "ip" {
			return nil
		}
		if t == "quick" {
			var q []core.Probe
			for _, p := range all {
				if p.Quick {
					q = append(q, p)
				}
			}
			return q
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
	if len(out) == 0 {
		return all
	}
	return out
}
