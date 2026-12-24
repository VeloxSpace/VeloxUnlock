package main

import (
	"bytes"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/VeloxSpace/VeloxUnlock/internal/core"
)

func TestDefaultWatchdogScalingAndRetriesDefault(t *testing.T) {
	oAll, err := parseFlags([]string{"-p", "all"}, &bytes.Buffer{})
	if err != nil || oAll.Watchdog != 90*time.Second || oAll.Retries != 0 {
		t.Fatalf("expected all watchdog=90s retries=0, got wd=%v retries=%d err=%v", oAll.Watchdog, oAll.Retries, err)
	}
	oCmp, err := parseFlags([]string{"--compare"}, &bytes.Buffer{})
	if err != nil || oCmp.Watchdog != 120*time.Second {
		t.Fatalf("expected compare watchdog=120s, got wd=%v err=%v", oCmp.Watchdog, err)
	}
	oQuick, err := parseFlags([]string{"-p", "quick"}, &bytes.Buffer{})
	if err != nil || oQuick.Watchdog != 45*time.Second {
		t.Fatalf("expected quick watchdog=45s, got wd=%v err=%v", oQuick.Watchdog, err)
	}
	oCustom, err := parseFlags([]string{"-p", "all", "--watchdog", "15"}, &bytes.Buffer{})
	if err != nil || oCustom.Watchdog != 15*time.Second {
		t.Fatalf("expected explicit watchdog=15s override, got wd=%v err=%v", oCustom.Watchdog, err)
	}
}

func TestInvalidPresetExits2(t *testing.T) {
	for _, preset := range []string{"bogus", "ai,bogus"} {
		var out, errBuf bytes.Buffer
		code := run([]string{"-p", preset}, &out, &errBuf)
		if code != 2 || !strings.Contains(errBuf.String(), "valid values") {
			t.Fatalf("preset %q: expected exit 2 with valid values, got code=%d stderr=%q", preset, code, errBuf.String())
		}
	}
}

func TestVersionHelpList(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--version"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "VeloxUnlock v") {
		t.Fatalf("unexpected --version: code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"--help"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Valid presets:") {
		t.Fatalf("unexpected --help: code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"--list"}, &out, &errBuf); code != 0 || len(strings.Split(strings.TrimSpace(out.String()), "\n")) != 58 {
		t.Fatalf("unexpected --list: code=%d lines=%d", code, len(strings.Split(strings.TrimSpace(out.String()), "\n")))
	}
}

func TestWatchdogPartialJSONOutputsCompleteFalseAndExits3(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Hold open silently (tarpit)
			go func(conn net.Conn) {
				buf := make([]byte, 16)
				_, _ = conn.Read(buf)
				time.Sleep(5 * time.Second)
				_ = conn.Close()
			}(c)
		}
	}()

	var out, errBuf bytes.Buffer
	code := run([]string{
		"-p", "quick",
		"--socks5", "socks5h://" + ln.Addr().String(),
		"--timeout", "1",
		"--watchdog", "1",
		"--json",
	}, &out, &errBuf)
	if code != 3 {
		t.Fatalf("expected exit 3 on watchdog truncation, got %d (stderr=%q)", code, errBuf.String())
	}
	var rep core.RunReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("expected pure valid JSON on stdout, got parse error %v: %q", err, out.String())
	}
	if rep.Complete || len(rep.UntestedIDs) == 0 {
		t.Fatalf("expected complete=false and non-empty untestedIds, got complete=%v untested=%v", rep.Complete, rep.UntestedIDs)
	}
}
