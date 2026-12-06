package cf_secrets

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// These tests pin down the locking contract of provider rebuilds: opening and
// pinging providers is network I/O and must never run under the mutex that
// Get(), Health(), Metrics() and Shutdown() take. Each test makes the provider
// ping slow on purpose with a gated fake Vault and then requires the readers to
// stay fast. Against an implementation that holds the mutex across the rebuild
// the within() guard fails instead of the test hanging.
//
// OnConfigReload is called directly with a SecretsConfig, so the tests do not
// depend on the file watcher.

const (
	// readerBudget is how long a reader may take while a rebuild is in flight.
	// It is far below the slow ping (seconds) and far above a mutex handoff.
	readerBudget = time.Second
	// reloadSource is the config source name the tests give the component.
	reloadSource = "secrets"
	// providerName is the provider every test serves.
	providerName = "bao"
)

var secretRef = Ref{Path: "app/db", Key: "k"}

// within runs fn and fails the test if it does not finish inside d. The
// goroutine is left to finish on its own so a failure is reported, not a hang.
func within(t *testing.T, d time.Duration, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s did not finish within %v: a reader is blocked behind a slow provider rebuild", what, d)
	}
}

// vaultFake is a minimal Vault whose health endpoint can be held and failed.
type vaultFake struct {
	srv       *httptest.Server
	value     string        // what the KV read returns under key "k"
	gated     bool          // health blocks until open()
	healthHit chan struct{} // receives once per health request
	release   chan struct{}
	once      sync.Once
	status    atomic.Int32 // health response status once released
}

func newVaultFake(t *testing.T, value string, gated bool) *vaultFake {
	t.Helper()
	f := &vaultFake{
		value:     value,
		gated:     gated,
		healthHit: make(chan struct{}, 64),
		release:   make(chan struct{}),
	}
	f.status.Store(http.StatusOK)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sys/health", func(w http.ResponseWriter, r *http.Request) {
		select {
		case f.healthHit <- struct{}{}:
		default:
		}
		if f.gated {
			select {
			case <-f.release:
			case <-r.Context().Done():
				return
			}
		}
		w.WriteHeader(int(f.status.Load()))
	})
	mux.HandleFunc("/v1/secret/data/app/db", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"data": map[string]any{"k": f.value}},
		})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(func() {
		f.open() // let held requests finish so Close does not wait on them
		f.srv.Close()
	})
	return f
}

// open lets held and future health requests through.
func (f *vaultFake) open() { f.once.Do(func() { close(f.release) }) }

func (f *vaultFake) awaitHealthHit(t *testing.T) {
	t.Helper()
	select {
	case <-f.healthHit:
	case <-time.After(5 * time.Second):
		t.Fatal("rebuild never pinged the provider: reload did not start")
	}
}

// config points the single provider at this fake.
func (f *vaultFake) config(timeoutSec float64, degraded *bool) SecretsConfig {
	return SecretsConfig{
		Providers: map[string]ProviderConfig{
			providerName: {
				Kind:              "openbao",
				Address:           f.srv.URL,
				Token:             "s.test",
				AllowInsecureHTTP: boolPtr(true),
				TimeoutSec:        timeoutSec,
			},
		},
		DegradedMode: degraded,
	}
}

func newReloadComponent(t *testing.T, first *vaultFake, degraded *bool) *CFSecrets {
	t.Helper()
	c := New(WithConfig(first.config(10, degraded)), WithLogger(discardLogger()))
	if err := c.Init(context.Background(), nil); err != nil {
		t.Fatalf("Init: %v", err)
	}
	t.Cleanup(func() { _ = c.Shutdown(context.Background()) })
	// Let OnConfigReload accept calls for this source without a config component.
	c.configSource = reloadSource
	return c
}

func getValue(c *CFSecrets) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return c.GetString(ctx, providerName, secretRef)
}

func runAsync(fn func()) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	return done
}

func awaitDone(t *testing.T, done <-chan struct{}, d time.Duration, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s did not finish within %v", what, d)
	}
}

func (c *CFSecrets) currentAddress() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg.Providers[providerName].Address
}

func (c *CFSecrets) currentDegraded() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.degradedMode
}

// TestReloadPingDoesNotBlockReaders is the core regression: while a reload
// pings the new provider, Get, Health and Metrics keep serving from the current
// drivers.
func TestReloadPingDoesNotBlockReaders(t *testing.T) {
	a := newVaultFake(t, "from-a", false)
	b := newVaultFake(t, "from-b", true)
	c := newReloadComponent(t, a, nil)

	reloaded := runAsync(func() { c.OnConfigReload(reloadSource, ptr(b.config(10, nil))) })
	b.awaitHealthHit(t)

	within(t, readerBudget, "Get", func() {
		got, err := getValue(c)
		if err != nil || got != "from-a" {
			t.Errorf("Get during rebuild = %q, %v; want from-a", got, err)
		}
	})
	within(t, readerBudget, "Health", func() {
		if err := c.Health(context.Background()); err != nil {
			t.Errorf("Health during rebuild: %v", err)
		}
	})
	within(t, readerBudget, "Metrics", func() {
		if len(c.Metrics()) == 0 {
			t.Errorf("Metrics empty while initialized")
		}
	})

	b.open()
	awaitDone(t, reloaded, 10*time.Second, "OnConfigReload")

	got, err := getValue(c)
	if err != nil || got != "from-b" {
		t.Fatalf("Get after reload = %q, %v; want from-b", got, err)
	}
	if err := c.Health(context.Background()); err != nil {
		t.Fatalf("Health after reload: %v", err)
	}
	if addr := c.currentAddress(); addr != b.srv.URL {
		t.Fatalf("config address = %q after reload, want %q", addr, b.srv.URL)
	}
}

// TestReloadPingTimeoutKeepsLastGood pins the failure path: a provider that
// never answers within timeout_sec leaves the old drivers and the old config in
// place.
func TestReloadPingTimeoutKeepsLastGood(t *testing.T) {
	a := newVaultFake(t, "from-a", false)
	b := newVaultFake(t, "from-b", true) // never opened: the ping must time out
	c := newReloadComponent(t, a, nil)

	reloaded := runAsync(func() { c.OnConfigReload(reloadSource, ptr(b.config(0.4, nil))) })
	b.awaitHealthHit(t)
	awaitDone(t, reloaded, 10*time.Second, "OnConfigReload")

	got, err := getValue(c)
	if err != nil || got != "from-a" {
		t.Fatalf("Get after failed reload = %q, %v; want from-a", got, err)
	}
	if addr := c.currentAddress(); addr != a.srv.URL {
		t.Fatalf("config address = %q after failed reload, want last-good %q", addr, a.srv.URL)
	}
	if err := c.Health(context.Background()); err != nil {
		t.Fatalf("Health after failed reload: %v", err)
	}
}

// TestFailedReloadDoesNotChangeDegradedMode: a rejected reload must leave every
// setting as it was. The old code applied degraded_mode before the build and
// only restored the provider config on failure.
func TestFailedReloadDoesNotChangeDegradedMode(t *testing.T) {
	a := newVaultFake(t, "from-a", false)
	bad := newVaultFake(t, "from-bad", false)
	bad.status.Store(http.StatusInternalServerError)
	c := newReloadComponent(t, a, boolPtr(true))
	if !c.currentDegraded() {
		t.Fatal("degraded_mode not on after Init")
	}

	// degraded_mode=false makes the failing ping fatal, so the reload is rejected.
	c.OnConfigReload(reloadSource, ptr(bad.config(10, boolPtr(false))))

	if !c.currentDegraded() {
		t.Fatal("failed reload switched degraded_mode off")
	}
	if addr := c.currentAddress(); addr != a.srv.URL {
		t.Fatalf("config address = %q after failed reload, want %q", addr, a.srv.URL)
	}
	got, err := getValue(c)
	if err != nil || got != "from-a" {
		t.Fatalf("Get after failed reload = %q, %v; want from-a", got, err)
	}
}

// TestDegradedReloadMarksUnhealthy covers the tolerated-failure path of the
// rebuild: with degraded_mode on, a failing ping installs the providers anyway
// and Health reports it.
func TestDegradedReloadMarksUnhealthy(t *testing.T) {
	a := newVaultFake(t, "from-a", false)
	bad := newVaultFake(t, "from-bad", false)
	bad.status.Store(http.StatusInternalServerError)
	c := newReloadComponent(t, a, nil)

	c.OnConfigReload(reloadSource, ptr(bad.config(10, boolPtr(true))))

	if !c.currentDegraded() {
		t.Fatal("degraded_mode not applied by a successful reload")
	}
	if addr := c.currentAddress(); addr != bad.srv.URL {
		t.Fatalf("config address = %q, want %q", addr, bad.srv.URL)
	}
	err := c.Health(context.Background())
	if err == nil || !strings.Contains(err.Error(), "unhealthy providers") {
		t.Fatalf("Health = %v, want unhealthy providers", err)
	}
	if got := metricNamed(t, c.Metrics(), "cf_secrets_degraded_mode"); got != 1 {
		t.Fatalf("degraded gauge = %v, want 1", got)
	}
}

// TestShutdownDuringReloadDoesNotBlockOrResurrect covers both halves of the
// swap guard: Shutdown must not queue behind the rebuild, and a reload that
// finishes after Shutdown must not install drivers into a stopped component.
func TestShutdownDuringReloadDoesNotBlockOrResurrect(t *testing.T) {
	a := newVaultFake(t, "from-a", false)
	b := newVaultFake(t, "from-b", true)
	c := newReloadComponent(t, a, nil)

	reloaded := runAsync(func() { c.OnConfigReload(reloadSource, ptr(b.config(10, nil))) })
	b.awaitHealthHit(t)

	within(t, readerBudget, "Shutdown", func() {
		if err := c.Shutdown(context.Background()); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
	})

	b.open()
	awaitDone(t, reloaded, 10*time.Second, "OnConfigReload")

	c.mu.RLock()
	n := len(c.drivers)
	c.mu.RUnlock()
	if n != 0 {
		t.Fatalf("reload installed %d drivers after Shutdown", n)
	}
	if _, err := getValue(c); err == nil || !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("Get after Shutdown = %v, want not initialized", err)
	}
	if err := c.Health(context.Background()); err == nil {
		t.Fatal("Health reports ok on a shut down component")
	}
}

// TestConcurrentReloadsAndReaders hammers swap against readers. Its value is
// under -race: every field the readers touch must be guarded across reloads,
// and a reader must never see the provider vanish mid-swap.
func TestConcurrentReloadsAndReaders(t *testing.T) {
	a := newVaultFake(t, "from-a", false)
	b := newVaultFake(t, "from-b", false)
	c := newReloadComponent(t, a, nil)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var failures atomic.Int64
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if got, err := getValue(c); err != nil || (got != "from-a" && got != "from-b") {
					failures.Add(1)
				}
				if err := c.Health(context.Background()); err != nil {
					failures.Add(1)
				}
				_ = c.Metrics()
			}
		}()
	}

	cfgs := []SecretsConfig{b.config(10, nil), a.config(10, nil)}
	for i := 0; i < 8; i++ {
		c.OnConfigReload(reloadSource, ptr(cfgs[i%2]))
	}
	close(stop)
	wg.Wait()

	if got := failures.Load(); got != 0 {
		t.Fatalf("%d reader calls failed during reloads; a swap must never expose a missing provider", got)
	}
	got, err := getValue(c)
	if err != nil || got != "from-a" {
		t.Fatalf("Get after reload storm = %q, %v; want from-a", got, err)
	}
}

func ptr[T any](v T) *T { return &v }
