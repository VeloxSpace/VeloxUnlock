package providers

import (
	"net/http"
	"testing"

	"github.com/VeloxSpace/VeloxUnlock/internal/core"
)

func TestSpotifyAccuracy(t *testing.T) {
	cases := []struct {
		name string
		resp *core.Response
		want core.Status
		reg  string
	}{
		{"launched US", &core.Response{Status: 200, Body: `{"status":311,"country":"US","is_country_launched":true}`}, core.StatusUnlocked, "US"},
		{"not launched CN", &core.Response{Status: 200, Body: `{"status":320,"country":"CN","is_country_launched":false}`}, core.StatusRegionBlock, "CN"},
		// Regression: US/JP exits reported REGION on a bare 320 with the
		// launched flag absent. That is validation rejection, not geo.
		{"320 US launched absent", &core.Response{Status: 200, Body: `{"status":320,"country":"US"}`}, core.StatusError, "US"},
		{"320 JP launched absent", &core.Response{Status: 200, Body: `{"status":320,"country":"JP"}`}, core.StatusError, "JP"},
		{"320 CN launched absent", &core.Response{Status: 200, Body: `{"status":320,"country":"CN"}`}, core.StatusRegionBlock, "CN"},
		{"320 no country", &core.Response{Status: 200, Body: `{"status":320}`}, core.StatusError, ""},
		{"311 JP launched absent", &core.Response{Status: 200, Body: `{"status":311,"country":"JP"}`}, core.StatusUnlocked, "JP"},
		{"403", &core.Response{Status: 403, Body: `forbidden`}, core.StatusIPBlocked, ""},
		{"network", nil, core.StatusError, ""},
	}
	for _, c := range cases {
		if r := EvalSpotify(c.resp); r.Status != c.want || r.Region != c.reg {
			t.Fatalf("spotify %s: got %+v want %s/%s", c.name, r, c.want, c.reg)
		}
	}
}

func TestMaxAccuracy(t *testing.T) {
	boot := &core.Response{Status: 200, Body: `{"routing":{"domain":"api.max.com","tenant":"beam","env":"prd","homeMarket":"us"}}`}
	meUS := &core.Response{Status: 200, Body: `{"data":{"attributes":{"currentLocationTerritory":"US"}}}`}
	web := func(loc string) *core.Response {
		h := http.Header{}
		h.Set("Location", loc)
		return &core.Response{Status: 302, Headers: h}
	}
	// Regression: REGION [US] — hbomax.com redirect is the US rebrand,
	// not a geo verdict, when territory already verified US.
	if r := EvalMax(boot, meUS, web("https://www.hbomax.com/")); r.Status != core.StatusUnlocked || r.Region != "US" {
		t.Fatalf("max US hbomax redirect must UNLOCK: %+v", r)
	}
	if r := EvalMax(boot, meUS, web("https://www.max.com/geo-availability")); r.Status != core.StatusRegionBlock || r.Region != "US" {
		t.Fatalf("max geo-availability must REGION: %+v", r)
	}
	if r := EvalMax(boot, nil, web("https://www.hbomax.com/")); r.Status != core.StatusPartial || r.Region != "US" {
		t.Fatalf("max home-only must PARTIAL US: %+v", r)
	}
	if r := EvalMax(&core.Response{Status: 200, Body: `{}`}, nil, nil); r.Status != core.StatusError {
		t.Fatalf("max bootstrap schema change must ERROR not REGION: %+v", r)
	}
	if r := EvalMax(&core.Response{Status: 403, Body: `forbidden`}, nil, nil); r.Status != core.StatusIPBlocked {
		t.Fatalf("max bootstrap 403 must BLOCKED: %+v", r)
	}
	if r := EvalMax(nil, nil, nil); r.Status != core.StatusError {
		t.Fatalf("max network failure must ERROR: %+v", r)
	}
}

func TestAbemaAccuracy(t *testing.T) {
	cases := []struct {
		name string
		resp *core.Response
		want core.Status
	}{
		{"nested JP", &core.Response{Status: 200, Body: `{"data":{"isoCountryCode":"JP"}}`}, core.StatusUnlocked},
		{"nested not allowed", &core.Response{Status: 200, Body: `{"data":{"isAllowed":false,"isoCountryCode":"US"}}`}, core.StatusRegionBlock},
		{"403 with JP iso is block not unlock", &core.Response{Status: 403, Body: `{"isoCountryCode":"JP"}`}, core.StatusIPBlocked},
		{"200 US", &core.Response{Status: 200, Body: `{"isoCountryCode":"US"}`}, core.StatusRegionBlock},
		{"200 bare", &core.Response{Status: 200, Body: `{}`}, core.StatusPartial},
		{"500", &core.Response{Status: 500, Body: `err`}, core.StatusError},
		{"network", nil, core.StatusError},
	}
	for _, c := range cases {
		if r := EvalAbema(c.resp); r.Status != c.want {
			t.Fatalf("abema %s: got %+v want %s", c.name, r, c.want)
		}
	}
}

func TestDMMAccuracy(t *testing.T) {
	cases := []struct {
		name string
		resp *core.Response
		want core.Status
	}{
		{"foreign false", &core.Response{Status: 200, Body: `{"data":{"client":{"isForeignAccess":false}}}`}, core.StatusUnlocked},
		{"foreign true", &core.Response{Status: 200, Body: `{"data":{"client":{"isForeignAccess":true,"country":"US"}}}`}, core.StatusRegionBlock},
		{"403 no verdict is block not region", &core.Response{Status: 403, Body: `forbidden`}, core.StatusIPBlocked},
		{"graphql errors", &core.Response{Status: 200, Body: `{"errors":[{"message":"bad"}]}`}, core.StatusError},
		{"network", nil, core.StatusError},
	}
	for _, c := range cases {
		if r := EvalDMM(c.resp); r.Status != c.want {
			t.Fatalf("dmm %s: got %+v want %s", c.name, r, c.want)
		}
	}
}

func TestMyTVSuperAccuracy(t *testing.T) {
	if r := EvalMyTVSuper(&core.Response{Status: 200, Body: `<html>home</html>`}, "HK"); r.Status != core.StatusReachable || r.Confidence != core.ConfidenceLow || r.Region != "HK" {
		t.Fatalf("mytv homepage must stay REACHABLE/low: %+v", r)
	}
	if r := EvalMyTVSuper(&core.Response{Status: 200, Body: `This service is not available in your region`}, "US"); r.Status != core.StatusRegionBlock {
		t.Fatalf("mytv geo notice must REGION: %+v", r)
	}
	if r := EvalMyTVSuper(&core.Response{Status: 403, Body: `forbidden`}, "US"); r.Status != core.StatusIPBlocked {
		t.Fatalf("mytv 403 must BLOCKED: %+v", r)
	}
	if r := EvalMyTVSuper(&core.Response{Status: 500, Body: `err`}, ""); r.Status != core.StatusError {
		t.Fatalf("mytv 500 must ERROR: %+v", r)
	}
	if r := EvalMyTVSuper(nil, ""); r.Status != core.StatusError {
		t.Fatalf("mytv network failure must ERROR: %+v", r)
	}
}
