# MailCheck

A professional, modular Go package for high-accuracy email and domain validation.

## Features

- **Common Provider Check**: Instantly validates emails from popular services (Gmail, Outlook, etc.).
- **Disposable Email Detection**: Blocks temporary and disposable email domains using configurable lists.
- **Blacklisted TLDs**: Prevents registrations from TLDs commonly associated with spam (e.g., `.tk`, `.ml`).
- **Heuristic Analysis**: Detects suspicious domains based on length, character patterns, and entropy.
- **Fast Infrastructure Check**: Verifies if a domain has an active web presence.
- **Fully Configurable**: Easily extend popular domains, blocked TLDs, and disposable lists.



> **Disclaimer**: While `mailcheck` uses comprehensive community lists and advanced heuristics, it cannot guarantee 100% detection of all temporary or disposable email addresses as and when they are created.

## Installation

```bash
go get github.com/jigarvarma2k20/mailcheck
```

## Usage

### Basic Usage (Zero Config)

By default, `mailcheck` will try to fetch the latest disposable domain list from GitHub. If the network is unavailable, it will automatically fall back to a local `domains.txt` file.

```go
package main

import (
    "fmt"
    "github.com/jigarvarma2k20/mailcheck"
)

func main() {
    // Works out of the box with default GitHub list + fallback
    v := mailcheck.New(mailcheck.Config{})
    defer v.Stop()
    
    if v.Validate("user@gmail.com") {
        fmt.Println("Valid email!")
    }
}
```

### Advanced Configuration

```go
v := mailcheck.New(mailcheck.Config{
    DisposableFile: "path/to/disposable_domains.txt",
    DisposableURLs: []string{
        "https://raw.githubusercontent.com/TempMailDetector/Temporary-Email-Domain-Blocklist/refs/heads/main/domains.txt",
    },
    UpdateInterval: 24 * time.Hour, // Optional: defaults to 24h if URLs are set
    PopularDomains: []string{"gmail.com", "yahoo.com", "outlook.com"},
    BlockedTLDs:    []string{"xyz", "top", "party"},
    DialTimeout:    500 * time.Millisecond,
})
defer v.Stop()
```

## Methods

- `Validate(email string) bool`: Comprehensive validation check.
- `IsPopularDomain(domain string) bool`: Check if domain is a major provider.
- `IsDisposableDomain(domain string) bool`: Check against disposable list.
- `IsBlockedTLD(domain string) bool`: Check if TLD is blacklisted.
- `HasWebsiteFast(domain string) bool`: Quick TCP check for web presence.

## Credits

Special thanks to [TempMailDetector](https://github.com/TempMailDetector/Temporary-Email-Domain-Blocklist) for providing the comprehensive [disposable domain list](https://raw.githubusercontent.com/TempMailDetector/Temporary-Email-Domain-Blocklist/refs/heads/main/domains.txt) used in this project.

## License

MIT
