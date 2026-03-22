package mailcheck

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultDialTimeout   = 450 * time.Millisecond
	DefaultDisposableURL = "https://raw.githubusercontent.com/TempMailDetector/Temporary-Email-Domain-Blocklist/refs/heads/main/domains.txt"
)

// Validator provides methods for validating emails and domains.
type Validator struct {
	mu                sync.RWMutex
	disposableDomains map[string]struct{}
	popularDomains    map[string]struct{}
	blockedTLDs       map[string]struct{}
	dialTimeout       time.Duration
	stopChan          chan struct{}
}

// Config allows for customizing the Validator instance.
type Config struct {
	// DisposableFile is the path to a local text file containing disposable domains (one per line).
	// If empty, and no DisposableURLs succeed, it defaults to "domains.txt".
	DisposableFile string

	// DisposableURLs is a list of URLs to remote text files containing disposable domains.
	// Defaults to DefaultDisposableURL if empty.
	DisposableURLs []string

	// UpdateInterval is the period after which the URLs will be re-fetched automatically.
	// If 0 and DisposableURLs are provided, it defaults to 24 hours.
	UpdateInterval time.Duration

	// PopularDomains is an optional list of domains to treat as trusted providers.
	// If empty, the package's DefaultPopularDomains will be used.
	PopularDomains []string

	// BlockedTLDs is an optional list of top-level domains to block.
	// If empty, the package's DefaultBlockedTLDs will be used.
	BlockedTLDs []string

	// DialTimeout is the timeout for the TCP connection check (HasWebsiteFast).
	// If not set, a default of 450ms is used.
	DialTimeout time.Duration
}

// New creates and initializes a new Validator using the provided configuration.
// It handles loading disposable domain lists from local files and remote URLs,
// and sets up the internal allow/block lists.
func New(config Config) *Validator {
	v := &Validator{
		disposableDomains: make(map[string]struct{}),
		popularDomains:    make(map[string]struct{}),
		blockedTLDs:       make(map[string]struct{}),
		dialTimeout:       config.DialTimeout,
		stopChan:          make(chan struct{}),
	}

	if v.dialTimeout == 0 {
		v.dialTimeout = defaultDialTimeout
	}

	// Load disposable domains from URLs (try default if none provided)
	urls := config.DisposableURLs
	if len(urls) == 0 {
		urls = []string{DefaultDisposableURL}
	}

	loadedFromURL := false
	for _, url := range urls {
		if err := v.loadDisposableURL(url); err == nil {
			loadedFromURL = true
		}
	}

	// Fallback to file if URL loading failed OR if a file was explicitly provided
	if !loadedFromURL || config.DisposableFile != "" {
		filePath := config.DisposableFile
		if filePath == "" {
			filePath = "domains.txt"
		}
		v.loadDisposableFile(filePath)
	}

	// Start auto-update if URLs are present. Default to 24 hours if not set.
	updateInterval := config.UpdateInterval
	if updateInterval == 0 && len(urls) > 0 {
		updateInterval = 24 * time.Hour
	}

	if updateInterval > 0 && len(urls) > 0 {
		go v.startAutoUpdate(updateInterval, urls)
	}

	// Load popular domains
	popular := config.PopularDomains
	if len(popular) == 0 {
		popular = DefaultPopularDomains
	}
	for _, d := range popular {
		v.popularDomains[strings.ToLower(d)] = struct{}{}
	}

	// Load blocked TLDs
	tlds := config.BlockedTLDs
	if len(tlds) == 0 {
		tlds = DefaultBlockedTLDs
	}
	for _, t := range tlds {
		v.blockedTLDs[strings.ToLower(t)] = struct{}{}
	}

	return v
}

// Stop halts the background auto-update goroutine if one is running.
// It is recommended to call this when the application is shutting down to prevent resource leaks.
func (v *Validator) Stop() {
	close(v.stopChan)
}

func (v *Validator) startAutoUpdate(interval time.Duration, urls []string) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			v.loadDisposableURLs(urls)
		case <-v.stopChan:
			return
		}
	}
}

func (v *Validator) loadDisposableURLs(urls []string) {
	for _, url := range urls {
		v.loadDisposableURL(url)
	}
}

func (v *Validator) loadFromReader(r io.Reader) {
	scanner := bufio.NewScanner(r)
	newDomains := make(map[string]struct{})
	for scanner.Scan() {
		d := strings.TrimSpace(scanner.Text())
		if d != "" {
			newDomains[strings.ToLower(d)] = struct{}{}
		}
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	for d := range newDomains {
		v.disposableDomains[d] = struct{}{}
	}
}

func (v *Validator) loadDisposableFile(path string) {
	file, err := os.Open(path)
	if err != nil {
		fmt.Printf("Warning: could not load disposable domains from %s: %v\n", path, err)
		return
	}
	defer file.Close()
	v.loadFromReader(file)
}

func (v *Validator) loadDisposableURL(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return fmt.Errorf("could not fetch from %s: %v", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("received status %d from %s", resp.StatusCode, url)
	}

	v.loadFromReader(resp.Body)
	return nil
}

// IsPopularDomain returns true if the domain is a well-known email provider
// (e.g., gmail.com, outlook.com). This is often used to bypass stricter checks.
func (v *Validator) IsPopularDomain(domain string) bool {
	_, ok := v.popularDomains[strings.ToLower(domain)]
	return ok
}

// IsDisposableDomain returns true if the domain or any of its parent domains
// exist in the loaded disposable domain lists.
func (v *Validator) IsDisposableDomain(domain string) bool {
	v.mu.RLock()
	defer v.mu.RUnlock()

	domain = strings.ToLower(domain)
	for {
		if _, blocked := v.disposableDomains[domain]; blocked {
			return true
		}

		i := strings.IndexByte(domain, '.')
		if i == -1 {
			break
		}

		domain = domain[i+1:]
	}
	return false
}

// IsBlockedTLD returns true if the domain's top-level domain is in the blocked list.
func (v *Validator) IsBlockedTLD(domain string) bool {
	last := strings.LastIndexByte(domain, '.')
	if last < 0 {
		return false
	}
	tld := domain[last+1:]
	_, ok := v.blockedTLDs[strings.ToLower(tld)]
	return ok
}

// HasWebsiteFast checks if the domain has a server responding on port 443 (HTTPS).
// This is a heuristic to verify if the domain has an active web infrastructure.
func (v *Validator) HasWebsiteFast(domain string) bool {
	conn, err := net.DialTimeout("tcp", domain+":443", v.dialTimeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// Validate performs a full validation sequence on the provided email address.
// It checks for popularity, disposable status, blocked TLDs, suspicious patterns,
// and basic web infrastructure.
func (v *Validator) Validate(email string) bool {
	_, domain, ok := strings.Cut(email, "@")
	if !ok {
		return false
	}

	domain = strings.ToLower(domain)

	if v.IsPopularDomain(domain) {
		return true
	}

	if v.IsDisposableDomain(domain) {
		return false
	}

	if v.IsBlockedTLD(domain) {
		return false
	}

	if SuspiciousDomain(domain) {
		return false
	}

	parent := GetParentDomain(domain)
	return v.HasWebsiteFast(parent)
}
