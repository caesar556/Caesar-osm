package webresearch

import "time"

// SafetyConfig controls public-research fetch safety limits.
type SafetyConfig struct {
	AllowedSchemes       []string
	MaxBodyBytes         int64
	MaxRedirects         int
	Timeout              time.Duration
	MaxQueries           int
	MaxPages             int
	MaxConcurrentFetches int
	PerHostMinInterval   time.Duration
	AllowPrivateNetworks bool // test-only escape hatch; default false
}

func DefaultSafetyConfig() SafetyConfig {
	return SafetyConfig{
		AllowedSchemes:       []string{"https"},
		MaxBodyBytes:         2 << 20, // 2 MiB
		MaxRedirects:         5,
		Timeout:              15 * time.Second,
		MaxQueries:           6,
		MaxPages:             5,
		MaxConcurrentFetches: 2,
		PerHostMinInterval:   500 * time.Millisecond,
	}
}

func (c SafetyConfig) withDefaults() SafetyConfig {
	d := DefaultSafetyConfig()
	if len(c.AllowedSchemes) == 0 {
		c.AllowedSchemes = d.AllowedSchemes
	}
	if c.MaxBodyBytes <= 0 {
		c.MaxBodyBytes = d.MaxBodyBytes
	}
	if c.MaxRedirects <= 0 {
		c.MaxRedirects = d.MaxRedirects
	}
	if c.Timeout <= 0 {
		c.Timeout = d.Timeout
	}
	if c.MaxQueries <= 0 {
		c.MaxQueries = d.MaxQueries
	}
	if c.MaxPages <= 0 {
		c.MaxPages = d.MaxPages
	}
	if c.MaxConcurrentFetches <= 0 {
		c.MaxConcurrentFetches = d.MaxConcurrentFetches
	}
	if c.PerHostMinInterval <= 0 {
		c.PerHostMinInterval = d.PerHostMinInterval
	}
	return c
}
