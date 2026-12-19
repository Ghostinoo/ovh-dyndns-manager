// Command dynhost periodically detects the host's public IPv4 and IPv6
// addresses and updates OVH DynHost records.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ghostinoo/ovh-dyndns-manager/internal/config"
	"github.com/ghostinoo/ovh-dyndns-manager/internal/dynhost"
	"github.com/ghostinoo/ovh-dyndns-manager/internal/ipdetect"
	"github.com/ghostinoo/ovh-dyndns-manager/internal/runner"
	"github.com/ghostinoo/ovh-dyndns-manager/internal/secrets"
)

const (
	defaultConfigPath   = "/config/config.yml"
	defaultUsernamePath = "/run/secrets/ovh_dynhost_username"
	defaultPasswordPath = "/run/secrets/ovh_dynhost_password"

	// dynhostRequestTimeout bounds each individual DynHost HTTP attempt. A
	// transient failure can therefore take up to MaxAttempts timeouts plus the
	// short backoff sleeps before the cycle continues.
	dynhostRequestTimeout = 10 * time.Second
)

// These are overridden at build time with -ldflags "-X main.version=...".
var (
	version   = "dev"
	commit    = "unknown"
	buildDate = "unknown"
)

type options struct {
	configPath   string
	usernamePath string
	passwordPath string
	once         bool
	showVersion  bool
	help         bool
	logLevel     string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// parseArgs parses the flag-only CLI. The third return value is true when the
// program should exit immediately without loading config or secrets.
func parseArgs(args []string, stdout, stderr io.Writer) (options, int, bool) {
	var opts options

	fs := flag.NewFlagSet("dynhost", flag.ContinueOnError)
	// Errors and help are rendered by printUsage below so output destinations
	// and double-dash spellings are under our control.
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}

	fs.StringVar(&opts.configPath, "config", defaultConfigPath, "path to YAML config file")
	fs.StringVar(&opts.usernamePath, "dynhost-username-file", defaultUsernamePath, "file containing the DynHost username")
	fs.StringVar(&opts.passwordPath, "dynhost-password-file", defaultPasswordPath, "file containing the DynHost password")
	fs.BoolVar(&opts.once, "once", false, "run one update cycle and exit")
	fs.BoolVar(&opts.showVersion, "version", false, "print version and exit")
	fs.StringVar(&opts.logLevel, "log-level", "", "override config log level (debug, info, warn, error)")
	fs.BoolVar(&opts.help, "help", false, "print this help and exit")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUsage(stdout)
			return options{}, 0, true
		}
		fmt.Fprintf(stderr, "dynhost: %v\n\n", err)
		printUsage(stderr)
		return options{}, 2, true
	}
	if opts.help {
		printUsage(stdout)
		return options{}, 0, true
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(
			stderr,
			"dynhost: unexpected argument %q: dynhost accepts flags only (no subcommands)\n\n",
			fs.Arg(0),
		)
		printUsage(stderr)
		return options{}, 2, true
	}
	if opts.showVersion {
		printVersion(stdout)
		return options{}, 0, true
	}

	return opts, 0, false
}

func printVersion(w io.Writer) {
	fmt.Fprintf(w, "dynhost %s (commit %s, built %s)\n", version, commit, buildDate)
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: dynhost [flags]

Periodically detect this host's public IPv4 and IPv6 addresses and update OVH
DynHost records through the DynHost endpoint. DynHost credentials come only
from files, never from the YAML config or environment variables.

Flags:
  --config <path>                    YAML configuration file (default "/config/config.yml")
  --dynhost-username-file <path>     File containing the DynHost username
                                     (default "/run/secrets/ovh_dynhost_username")
  --dynhost-password-file <path>     File containing the DynHost password
                                     (default "/run/secrets/ovh_dynhost_password")
  --once                             Run exactly one update cycle and exit
  --log-level <level>                Override log_level: debug, info, warn, or error
  --version                          Print version and exit
  --help                             Print this help and exit

Without --once, an update cycle runs immediately and then once per configured
interval. SIGINT and SIGTERM trigger a graceful shutdown.

Exit status:
  0  --once cycle completed (detection failures skip updates), or clean shutdown
  1  invalid config or secrets, failed --once updates, or a fatal badauth/abuse error
  2  invalid command-line usage
`)
}

func run(args []string, stdout, stderr io.Writer) int {
	opts, code, done := parseArgs(args, stdout, stderr)
	if done {
		return code
	}

	cfg, err := config.Load(opts.configPath)
	if err != nil {
		fmt.Fprintf(stderr, "dynhost: %v\n", err)
		return 1
	}

	levelName := cfg.LogLevel
	levelOverridden := strings.TrimSpace(opts.logLevel) != ""
	if levelOverridden {
		levelName = opts.logLevel
	}
	level, err := config.ParseLogLevel(levelName)
	if err != nil {
		if levelOverridden {
			fmt.Fprintf(stderr, "dynhost: invalid --log-level: %v\n", err)
			return 2
		}
		fmt.Fprintf(stderr, "dynhost: %v\n", err)
		return 1
	}

	logger := slog.New(slog.NewTextHandler(stdout, &slog.HandlerOptions{Level: level}))
	logger.Debug(
		"configuration loaded",
		"config", opts.configPath,
		"interval", cfg.Interval,
		"timeout", cfg.Timeout,
		"consensus_threshold", cfg.ConsensusThreshold,
		"subdomains", len(cfg.Subdomains),
	)

	// Read both credential files at startup. Errors name the file path, never
	// its contents.
	credentials, err := secrets.ReadCredentials(opts.usernamePath, opts.passwordPath)
	if err != nil {
		logger.Error("failed to load DynHost credentials", slog.Any("error", err))
		return 1
	}

	updater, err := dynhost.NewClient(dynhost.Options{
		Endpoint:       cfg.DynHost.Endpoint,
		Username:       credentials.Username,
		Password:       credentials.Password,
		RequestTimeout: dynhostRequestTimeout,
	})
	if err != nil {
		logger.Error("failed to configure DynHost client", slog.Any("error", err))
		return 1
	}
	detector, err := ipdetect.New(cfg.Timeout, cfg.ConsensusThreshold, nil)
	if err != nil {
		logger.Error("failed to configure IP detector", slog.Any("error", err))
		return 1
	}
	updateRunner, err := runner.New(cfg, detector, updater, logger)
	if err != nil {
		logger.Error("failed to initialize updater", slog.Any("error", err))
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if opts.once {
		result := updateRunner.Cycle(ctx)
		if result.Fatal != nil {
			if errors.Is(result.Fatal, context.Canceled) || errors.Is(result.Fatal, context.DeadlineExceeded) {
				logger.Info("shutdown requested: update cycle interrupted")
				return 0
			}
			logger.Error("fatal DynHost error", slog.Any("error", result.Fatal))
			return 1
		}
		if result.Failed > 0 {
			logger.Error("one or more DynHost updates failed", slog.Int("failed", result.Failed))
			return 1
		}
		return 0
	}

	if err := updateRunner.Run(ctx); err != nil {
		logger.Error("DynHost updater stopped", slog.Any("error", err))
		return 1
	}
	logger.Info("shutdown complete")
	return 0
}
