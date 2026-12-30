// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"strings"
	"time"

	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/storage"
	"github.com/sphildreth/lockpin/internal/web"
)

func cliLocalActor() string {
	uname := "unknown"
	if u, err := user.Current(); err == nil && u.Username != "" {
		uname = u.Username
	} else if envUser := os.Getenv("USER"); envUser != "" {
		uname = envUser
	}
	host := "localhost"
	if h, err := os.Hostname(); err == nil && h != "" {
		host = h
	}
	return fmt.Sprintf("cli_local:%s@%s", uname, host)
}

func isInteractiveStdin() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func cliSource() string {
	if isInteractiveStdin() {
		return "tty"
	}
	return "cli"
}

func cmdAdmin(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		printCommandHelp(stdout, specByName("lockdown"))
		return nil
	}
	if args[0] == "lockdown" {
		return cmdLockdown(args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "lockpin admin: unknown subcommand %q (available: lockdown)\n", args[0])
	return newUsageErr("unknown admin subcommand %q", args[0])
}

func cmdLockdown(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		printCommandHelp(stdout, specByName("lockdown"))
		return nil
	}
	sub := args[0]
	rest := args[1:]

	var cfgPath string
	var devLocal bool
	var jsonOut bool
	var reason string
	var revokeSessions bool
	var yesFlag bool
	var confirmFlag bool

	fs := flag.NewFlagSet("lockdown "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&cfgPath, "config", "", "path to lockpin.yaml configuration file")
	fs.BoolVar(&devLocal, "dev-insecure-localhost", false, "allow http://localhost issuer for local development only")

	switch sub {
	case "status":
		fs.BoolVar(&jsonOut, "json", false, "output lockdown status as JSON")
	case "lift":
		fs.StringVar(&reason, "reason", "", "reason for lifting lockdown")
	case "freeze":
		fs.StringVar(&reason, "reason", "", "incident reason for engaging freeze")
		fs.BoolVar(&revokeSessions, "revoke-sessions", false, "also revoke all active sessions and refresh tokens")
	case "evacuate":
		fs.StringVar(&reason, "reason", "", "incident reason for engaging evacuation")
		fs.BoolVar(&yesFlag, "yes", false, "confirm destructive Level 2 evacuation non-interactively")
		fs.BoolVar(&confirmFlag, "confirm", false, "confirm destructive Level 2 evacuation non-interactively")
	default:
		fmt.Fprintf(stderr, "lockpin lockdown: unknown subcommand %q (available: status, lift, freeze, evacuate)\n", sub)
		return newUsageErr("unknown lockdown subcommand %q", sub)
	}

	if err := fs.Parse(rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printCommandHelp(stdout, specByName("lockdown"))
			return nil
		}
		fmt.Fprintf(stderr, "lockpin lockdown %s: %v\n", sub, err)
		return newUsageErr("%s", err.Error())
	}
	if extra := fs.Args(); len(extra) > 0 {
		fmt.Fprintf(stderr, "lockpin lockdown %s: unexpected argument(s): %s\n", sub, strings.Join(extra, " "))
		return newUsageErr("unexpected argument(s): %s", strings.Join(extra, " "))
	}

	if sub == "evacuate" && !yesFlag && !confirmFlag {
		if !isInteractiveStdin() {
			return errors.New("refusing non-interactive evacuate without --yes or --confirm")
		}
		fmt.Fprint(stdout, "Type EVACUATE to terminate all sessions, revoke all tokens, and rotate signing keys: ")
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if strings.TrimSpace(line) != "EVACUATE" {
			return errors.New("evacuation aborted: confirmation text did not match EVACUATE")
		}
	}

	cfg, err := config.Load(cfgPath, config.LoadOptions{DevInsecureLocalhost: devLocal})
	if err != nil {
		return err
	}

	actor := cliLocalActor()
	source := cliSource()
	switch sub {
	case "lift":
		if strings.TrimSpace(reason) == "" {
			reason = "Lifted via local lockpin CLI"
		}
	case "freeze":
		if strings.TrimSpace(reason) == "" {
			reason = "Freeze engaged via local lockpin CLI"
		}
	case "evacuate":
		if strings.TrimSpace(reason) == "" {
			reason = "Emergency evacuation triggered via local lockpin CLI"
		}
	}

	sockPath := cfg.EffectiveControlSocket()
	if sub == "status" {
		if resp, ok := callLockdownControlSocket(sockPath, lockdownCTLRequest{Op: "status"}); ok {
			if !resp.OK {
				return errors.New(resp.Error)
			}
			return printLockdownStatus(stdout, *resp.Status, jsonOut)
		}
		// Fallback to direct DB access when control socket is unavailable.
		env, _ := loadEnvelopeIfNeeded(cfg)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		store, err := openStorage(ctx, cfg, env, false)
		if err != nil {
			return err
		}
		defer store.Close()
		status, err := buildLockdownStatus(ctx, store, nil, cfg.Security.EnableLegacyRS256)
		if err != nil {
			return err
		}
		return printLockdownStatus(stdout, status, jsonOut)
	}

	// Idempotent check for lift before transitioning.
	if resp, ok := callLockdownControlSocket(sockPath, lockdownCTLRequest{Op: "status"}); ok && resp.OK && resp.Status != nil {
		if sub == "lift" && resp.Status.Mode == storage.LockdownNormal {
			fmt.Fprintln(stdout, "LockPin is already in normal operating mode.")
			return nil
		}
		var confirmText string
		if sub == "evacuate" {
			confirmText = "EVACUATE"
		}
		tResp, tok := callLockdownControlSocket(sockPath, lockdownCTLRequest{
			Op:             sub,
			Reason:         reason,
			Actor:          actor,
			Source:         source,
			Confirm:        confirmText,
			RevokeSessions: revokeSessions,
		})
		if tok {
			if !tResp.OK {
				return errors.New(tResp.Error)
			}
			return printLockdownTransition(stdout, sub, *tResp.Result)
		}
	}

	// Direct database execution (out-of-band without HTTP/OIDC).
	env, err := loadEnvelope(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	store, err := openStorage(ctx, cfg, env, false)
	if err != nil {
		if errors.Is(err, storage.ErrVolumeLocked) {
			return fmt.Errorf("%w: running server did not respond on control socket %q", err, sockPath)
		}
		return err
	}
	defer store.Close()

	if sub == "lift" {
		st, err := store.GetLockdownState(ctx)
		if err != nil {
			return err
		}
		if st.Mode == storage.LockdownNormal {
			fmt.Fprintln(stdout, "LockPin is already in normal operating mode.")
			return nil
		}
	}

	mode := sub
	if sub == "lift" {
		mode = storage.LockdownNormal
	}
	lm := web.NewLockdownManager(cfg, store, env, nil, nil, nil)
	res, err := lm.Transition(ctx, web.LockdownTransitionRequest{
		Mode:           mode,
		Reason:         reason,
		Actor:          actor,
		Source:         source,
		RevokeSessions: revokeSessions,
	})
	if err != nil {
		return err
	}
	return printLockdownTransition(stdout, sub, res)
}

func loadEnvelopeIfNeeded(cfg *config.Config) (*crypto.Envelope, error) {
	if cfg.Storage.Provider == config.ProviderDecentDB && cfg.Storage.DecentDB.Encrypt {
		return loadEnvelope(cfg)
	}
	return nil, nil
}

func printLockdownStatus(w io.Writer, status lockdownStatusOutput, jsonOut bool) error {
	if jsonOut {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(status)
	}
	fmt.Fprintf(w, "auth_lockdown_mode:    %s\n", status.Mode)
	if status.EngagedAt != nil {
		fmt.Fprintf(w, "engaged_at:            %s\n", status.EngagedAt.UTC().Format(time.RFC3339))
	}
	if status.Actor != "" {
		fmt.Fprintf(w, "actor:                 %s\n", status.Actor)
	}
	if status.Source != "" {
		fmt.Fprintf(w, "source:                %s\n", status.Source)
	}
	if status.Reason != "" {
		fmt.Fprintf(w, "reason:                %s\n", status.Reason)
	}
	fmt.Fprintf(w, "active_sessions:       %d\n", status.ActiveSessions)
	fmt.Fprintf(w, "active_refresh_grants: %d\n", status.ActiveRefreshGrants)
	fmt.Fprintf(w, "active_kids:           %s\n", strings.Join(status.ActiveKIDs, ", "))
	if status.BootOverrideActive {
		fmt.Fprintf(w, "warning:               LOCKPIN_EMERGENCY_LIFT_ON_BOOT is active; unset after recovery\n")
	}
	return nil
}

func printLockdownTransition(w io.Writer, sub string, res storage.SetLockdownResult) error {
	switch sub {
	case "lift":
		fmt.Fprintf(w, "Emergency lockdown lifted (%s -> %s).\n", res.FromMode, res.State.Mode)
		fmt.Fprintf(w, "Reason: %s\n", res.State.Reason)
		fmt.Fprintf(w, "Actor:  %s\n", res.State.Actor)
		fmt.Fprintln(w, "Endpoints /login, /authorize, and /token are now accepting traffic again.")
	case "freeze":
		fmt.Fprintf(w, "Level 1 Auth Freeze engaged (%s -> %s).\n", res.FromMode, res.State.Mode)
		fmt.Fprintf(w, "Reason: %s\n", res.State.Reason)
		fmt.Fprintf(w, "Actor:  %s\n", res.State.Actor)
		if res.SessionsRevoked > 0 || res.GrantsRevoked > 0 {
			fmt.Fprintf(w, "Revoked sessions: %d, refresh grants: %d\n", res.SessionsRevoked, res.GrantsRevoked)
		}
		fmt.Fprintln(w, "Recovery: lockpin lockdown lift --reason \"Incident resolved\"")
	case "evacuate":
		fmt.Fprintf(w, "Level 2 Hard Evacuation complete (%s -> %s).\n", res.FromMode, res.State.Mode)
		fmt.Fprintf(w, "Reason: %s\n", res.State.Reason)
		fmt.Fprintf(w, "Actor:  %s\n", res.State.Actor)
		fmt.Fprintf(w, "Sessions revoked:       %d\n", res.SessionsRevoked)
		fmt.Fprintf(w, "Refresh grants revoked: %d\n", res.GrantsRevoked)
		fmt.Fprintf(w, "Pending tx purged:      %d\n", res.PendingTxPurged)
		fmt.Fprintf(w, "Auth codes purged:      %d\n", res.AuthCodesPurged)
		fmt.Fprintf(w, "Signing keys retired:   %d\n", res.SigningKeysRetired)
		fmt.Fprintf(w, "Signing keys installed: %d\n", res.SigningKeysInstalled)
		fmt.Fprintln(w, "Recovery: lockpin lockdown lift --reason \"Incident resolved\"")
	}
	return nil
}
