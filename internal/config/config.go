// Package config reads process configuration from the environment.
package config

import "os"

// Env returns the configured value or a default.
func Env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

// DatabaseSource keeps a missing PostgreSQL DSN from falling back to a file path.
func DatabaseSource() string {
	switch Env("CONNKIT_DB_DRIVER", "sqlite") {
	case "postgres":
		return os.Getenv("CONNKIT_DB_DSN")
	case "r2":
		return ""
	default:
		return Env("CONNKIT_DB_PATH", "data/connkit.db")
	}
}
