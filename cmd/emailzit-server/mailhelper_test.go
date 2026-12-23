package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/web"
)

// The write of the mail configuration at start is interrupted when the
// package of a new server restarts this service while it runs. It has to
// be written again, or the server stays without /etc/postfix/main.cf and
// no mail flows until an administrator saves the mail settings (found on a
// fresh appliance, 2026-11-15).
func TestTheMailConfigurationIsWrittenAgainAfterAnInterruptedTry(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	old := mailConfigRetry
	mailConfigRetry = 5 * time.Millisecond
	t.Cleanup(func() { mailConfigRetry = old })
	never := func() bool { return false }

	t.Run("a lost write is made good", func(t *testing.T) {
		tries := 0
		err := startMailConfig(context.Background(), quiet, func(context.Context) error {
			tries++
			if tries < mailConfigTries {
				return errors.New("postfix: signal: killed")
			}
			return nil
		}, never)
		if err != nil || tries != mailConfigTries {
			t.Fatalf("%d tries, err %v", tries, err)
		}
	})
	t.Run("a write that never works is given up on", func(t *testing.T) {
		tries := 0
		want := errors.New("no")
		err := startMailConfig(context.Background(), quiet, func(context.Context) error {
			tries++
			return want
		}, never)
		if !errors.Is(err, want) || tries != mailConfigTries {
			t.Fatalf("%d tries, err %v", tries, err)
		}
	})
	t.Run("a configuration another start wrote counts", func(t *testing.T) {
		tries := 0
		err := startMailConfig(context.Background(), quiet, func(context.Context) error {
			tries++
			return errors.New("postfix: signal: killed")
		}, func() bool { return true })
		if err != nil || tries != 1 {
			t.Fatalf("%d tries, err %v", tries, err)
		}
	})
	t.Run("a stopped service keeps what it wrote", func(t *testing.T) {
		// The mail helper leaves the files of an interrupted write in
		// place, so this start says so instead of claiming that another
		// start wrote them (the caller logs that the next start finishes
		// the job).
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		tries := 0
		err := startMailConfig(ctx, quiet, func(context.Context) error {
			tries++
			return errors.New("terminated")
		}, func() bool { return true })
		if err == nil || tries != 1 {
			t.Fatalf("%d tries, err %v", tries, err)
		}
	})
	t.Run("a stopping service does not wait", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		tries := 0
		start := time.Now()
		if err := startMailConfig(ctx, quiet, func(context.Context) error {
			tries++
			return errors.New("terminated")
		}, never); err == nil {
			t.Fatal("the error of the last try is kept")
		}
		if tries != 1 || time.Since(start) > time.Second {
			t.Fatalf("%d tries in %s", tries, time.Since(start))
		}
	})
}

// TestStartMailKnowsEverySetting: the mail helper writes the WHOLE mail
// configuration from the request it is given, so the start has to read
// every saved setting the panel sends. In 0.16.0 four were missing
// (routes, spamhaus_dqs, spamhaus_off, allow_dmarc_failures), so every
// restart, upgrade or crash of the helper silently threw away the routes
// of a domain, the paid Spamhaus key, the switched-off Spamhaus lists and
// the allowed DMARC failures - while the panel kept showing all of them.
func TestStartMailKnowsEverySetting(t *testing.T) {
	// Settings that never reach the mail helper: they are the panel's own.
	panelOnly := map[string]bool{
		"require_verification":  true, // the panel refuses to add a domain
		"dedicated":             true, // same
		"allow_private_imports": true, // the webmail's import
		"notice_to":             true, // where admin notices go
		"junk_days":             true, // the clean-up, run by the panel
		"trash_days":            true,
		"relay_password":        true, // kept in the root-only file, not here
	}
	jsonNames := func(t reflect.Type) map[string]bool {
		out := map[string]bool{}
		for i := range t.NumField() {
			tag, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
			if tag != "" && tag != "-" {
				out[tag] = true
			}
		}
		return out
	}
	saved := jsonNames(reflect.TypeOf(web.MailSettings{}))
	read := jsonNames(reflect.TypeOf(startMail{}))
	if len(saved) < 15 {
		t.Fatalf("only %d settings read out of web.MailSettings; the test no longer sees them", len(saved))
	}
	for name := range saved {
		if read[name] || panelOnly[name] {
			continue
		}
		t.Errorf("the panel saves %q but the start does not read it: it is dropped at every restart. "+
			"Add it to startMail and to the request, or name it in panelOnly with the reason.", name)
	}
	for name := range read {
		if !saved[name] {
			t.Errorf("the start reads %q, which the panel never saves", name)
		}
	}
}
