// Package runner schedules IP detection and DynHost updates, and reports a
// single cycle's results for both --once and long-running modes.
package runner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/ghostinoo/ovh-dyndns-manager/internal/config"
	"github.com/ghostinoo/ovh-dyndns-manager/internal/dynhost"
	"github.com/ghostinoo/ovh-dyndns-manager/internal/ipdetect"
)

// IPDetector detects an address for one family. *ipdetect.Detector implements it.
type IPDetector interface {
	Detect(ctx context.Context, family config.Family, services []string) ipdetect.Result
}

// Updater updates one DynHost record. *dynhost.Client implements it.
type Updater interface {
	Update(ctx context.Context, hostname, ip string) (dynhost.Result, error)
}

// UpdateResult is one attempted DynHost update.
type UpdateResult struct {
	Hostname string
	Family   config.Family
	IP       string
	Result   dynhost.Result
	Err      error
}

// CycleResult summarizes one update cycle. Fatal is set only for errors that
// must stop the runner: badauth, abuse, or context cancellation.
type CycleResult struct {
	Detected  map[config.Family]ipdetect.Result
	Updates   []UpdateResult
	Succeeded int
	Failed    int
	Fatal     error
}

// Runner performs update cycles.
type Runner struct {
	interval   time.Duration
	subdomains []config.Subdomain
	services   map[config.Family][]string
	detector   IPDetector
	updater    Updater
	logger     *slog.Logger
}

// New validates the dependencies and creates a Runner. Configuration parsing
// already rejects these invalid states; New checks them again so the runner is
// safe to construct directly.
func New(cfg *config.Config, detector IPDetector, updater Updater, logger *slog.Logger) (*Runner, error) {
	if cfg == nil {
		return nil, errors.New("runner: config is nil")
	}
	if len(cfg.Subdomains) == 0 {
		return nil, errors.New("runner: at least one subdomain must be configured")
	}
	if cfg.Interval <= 0 {
		return nil, fmt.Errorf("runner: interval must be greater than zero (got %s)", cfg.Interval)
	}
	if detector == nil {
		return nil, errors.New("runner: IP detector is nil")
	}
	if updater == nil {
		return nil, errors.New("runner: DynHost updater is nil")
	}
	if logger == nil {
		logger = slog.Default()
	}

	subdomains := make([]config.Subdomain, len(cfg.Subdomains))
	copy(subdomains, cfg.Subdomains)
	services := map[config.Family][]string{
		config.FamilyIPv4: append([]string(nil), cfg.IPv4Services...),
		config.FamilyIPv6: append([]string(nil), cfg.IPv6Services...),
	}

	return &Runner{
		interval:   cfg.Interval,
		subdomains: subdomains,
		services:   services,
		detector:   detector,
		updater:    updater,
		logger:     logger,
	}, nil
}

// Run performs one cycle immediately and then one cycle per interval until ctx
// is cancelled. A fatal DynHost error (badauth or abuse) stops the loop and is
// returned. Other update failures are logged and the next interval still runs.
// A context cancellation is a clean shutdown and returns nil.
func (r *Runner) Run(ctx context.Context) error {
	if res := r.Cycle(ctx); res.Fatal != nil {
		if ctx.Err() != nil {
			return nil
		}
		return res.Fatal
	}

	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			res := r.Cycle(ctx)
			if res.Fatal != nil {
				if ctx.Err() != nil {
					return nil
				}
				return res.Fatal
			}
		}
	}
}

// Cycle performs exactly one detection and update pass. IPv4 and IPv6 are
// detected concurrently and independently. Updates are attempted for every
// allowed family whose address reached consensus, in configuration order and
// IPv4-before-IPv6 order. The returned result always has Detected initialized.
func (r *Runner) Cycle(ctx context.Context) CycleResult {
	started := time.Now()
	result := CycleResult{Detected: make(map[config.Family]ipdetect.Result)}
	r.logger.Info("update cycle started")

	if err := ctx.Err(); err != nil {
		result.Fatal = err
		r.logger.Warn("update cycle interrupted", slog.Any("error", err))
		return result
	}

	requested := make(map[config.Family][]string)
	for _, subdomain := range r.subdomains {
		for _, family := range config.AllFamilies() {
			if subdomain.Allows(family) {
				requested[family] = append(requested[family], subdomain.Hostname)
			}
		}
	}

	type detectionJob struct {
		family   config.Family
		services []string
	}
	var jobs []detectionJob
	for _, family := range config.AllFamilies() {
		hosts := requested[family]
		if len(hosts) == 0 {
			continue
		}
		services := r.services[family]
		if len(services) == 0 {
			r.logger.Warn(
				"skipping IP family: configured subdomains request it but no detection services are configured",
				"family", family,
				"subdomains", hosts,
			)
			continue
		}
		jobs = append(jobs, detectionJob{family: family, services: services})
	}

	if len(jobs) > 0 {
		type detectionOutcome struct {
			family config.Family
			result ipdetect.Result
		}
		outcomes := make(chan detectionOutcome, len(jobs))
		for _, job := range jobs {
			go func(job detectionJob) {
				outcomes <- detectionOutcome{
					family: job.family,
					result: r.detector.Detect(ctx, job.family, job.services),
				}
			}(job)
		}
		for range jobs {
			outcome := <-outcomes
			result.Detected[outcome.family] = outcome.result
		}
	}

	for _, family := range config.AllFamilies() {
		detected, ok := result.Detected[family]
		if !ok {
			continue
		}
		if detected.IP != nil {
			r.logger.Info(
				"public IP detected with consensus",
				"family", family,
				"ip", detected.IP.String(),
				"votes", detected.Votes,
				"threshold", detected.Threshold,
				"services", len(detected.Services),
			)
			continue
		}
		reason := detected.Reason
		if reason == "" {
			reason = "consensus not reached"
		}
		r.logger.Warn(
			"public IP detection failed: family skipped for this cycle",
			"family", family,
			"votes", detected.Votes,
			"threshold", detected.Threshold,
			"reason", reason,
			"results", formatServiceResults(detected.Services),
		)
	}

	if err := ctx.Err(); err != nil {
		result.Fatal = err
		r.logger.Warn("update cycle interrupted", append(r.cycleAttrs(started, &result), slog.Any("error", err))...)
		return result
	}

	for _, subdomain := range r.subdomains {
		for _, family := range config.AllFamilies() {
			if !subdomain.Allows(family) {
				continue
			}
			detected, ok := result.Detected[family]
			if !ok || detected.IP == nil {
				continue
			}
			if err := ctx.Err(); err != nil {
				result.Fatal = err
				r.logger.Warn("update cycle interrupted", append(r.cycleAttrs(started, &result), slog.Any("error", err))...)
				return result
			}

			ip := detected.IP.String()
			r.logger.Info("updating DynHost record", "hostname", subdomain.Hostname, "family", family, "ip", ip)

			dynhostResult, err := r.updater.Update(ctx, subdomain.Hostname, ip)
			if err == nil && !dynhostResult.Status.Success() {
				err = fmt.Errorf("%w: status %q was returned without an error", dynhost.ErrUnexpected, dynhostResult.Status)
			}
			update := UpdateResult{
				Hostname: subdomain.Hostname,
				Family:   family,
				IP:       ip,
				Result:   dynhostResult,
				Err:      err,
			}
			result.Updates = append(result.Updates, update)

			if err == nil {
				result.Succeeded++
				message := "DynHost record updated"
				if dynhostResult.Status == dynhost.StatusNoChange {
					message = "DynHost record already up to date"
				}
				r.logger.Info(
					message,
					"hostname", subdomain.Hostname,
					"family", family,
					"ip", ip,
					"status", dynhostResult.Status,
					"attempts", dynhostResult.Attempts,
				)
				continue
			}

			result.Failed++
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				result.Fatal = err
				r.logger.Warn(
					"update cycle interrupted",
					append(r.cycleAttrs(started, &result), slog.Any("error", err))...,
				)
				return result
			}

			r.logUpdateFailure(subdomain.Hostname, family, dynhostResult, err)

			// badauth and abuse cannot be fixed by retrying with the same
			// configuration, so the daemon stops. The remaining hosts are not
			// hammered with requests that would fail the same way.
			if errors.Is(err, dynhost.ErrAuthentication) || errors.Is(err, dynhost.ErrAbuse) {
				result.Fatal = err
				r.logger.Error(
					"update cycle stopped by a fatal DynHost error",
					append(r.cycleAttrs(started, &result), slog.Any("error", err))...,
				)
				return result
			}
		}
	}

	r.logger.Info("update cycle completed", r.cycleAttrs(started, &result)...)
	return result
}

func (r *Runner) logUpdateFailure(hostname string, family config.Family, outcome dynhost.Result, err error) {
	attrs := []any{
		"hostname", hostname,
		"family", family,
		"status", outcome.Status,
		"attempts", outcome.Attempts,
	}
	if outcome.HTTPStatus != 0 {
		attrs = append(attrs, "http_status", outcome.HTTPStatus)
	}
	attrs = append(attrs, slog.Any("error", err))

	switch {
	case errors.Is(err, dynhost.ErrAuthentication):
		r.logger.Error("DynHost authentication failed: check the DynHost username and password secret files and the dynhost.endpoint setting", attrs...)
	case errors.Is(err, dynhost.ErrHostname):
		r.logger.Error("DynHost hostname is not associated with the configured credentials: add the hostname to the DynHost credentials in the OVH manager", attrs...)
	case errors.Is(err, dynhost.ErrAbuse):
		r.logger.Error("DynHost account is blocked for abuse: contact OVH support", attrs...)
	case errors.Is(err, dynhost.ErrTransient):
		r.logger.Error("DynHost update failed after retries", attrs...)
	default:
		r.logger.Error("DynHost update failed", attrs...)
	}
}

func (r *Runner) cycleAttrs(started time.Time, result *CycleResult) []any {
	attrs := []any{
		slog.Duration("duration", time.Since(started)),
		slog.Int("succeeded", result.Succeeded),
		slog.Int("failed", result.Failed),
	}
	for _, family := range config.AllFamilies() {
		detected, ok := result.Detected[family]
		if ok && detected.IP != nil {
			attrs = append(attrs, slog.String(string(family), detected.IP.String()))
		}
	}
	return attrs
}

func formatServiceResults(services []ipdetect.ServiceResult) string {
	if len(services) == 0 {
		return "no services queried"
	}
	parts := make([]string, 0, len(services))
	for _, service := range services {
		switch {
		case service.Err != "":
			parts = append(parts, fmt.Sprintf("%s => error: %s", service.Service, service.Err))
		case service.IP != nil:
			parts = append(parts, fmt.Sprintf("%s => %s", service.Service, service.IP.String()))
		default:
			parts = append(parts, fmt.Sprintf("%s => no result", service.Service))
		}
	}
	return strings.Join(parts, "; ")
}
