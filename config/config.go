package config

import "github.com/goravel/framework/contracts/config"

// Register supplies Access defaults through the owner-bound Configure view.
func Register(cfg config.Config) {
	cfg.Add("access.registration_enabled", cfg.Env("AUTH_REGISTRATION_ENABLED", false))
	cfg.Add("auth.guards.tenant", map[string]any{"driver": "tenant-session", "provider": "tenant"})
	cfg.Add("auth.guards.user", map[string]any{"driver": "session", "provider": "user"})
	cfg.Add("auth.providers.tenant", map[string]any{"driver": "tenant"})
	cfg.Add("auth.providers.user", map[string]any{"driver": "orm"})
	if cfg.Get("auth.defaults.guard") == nil {
		cfg.Add("auth.defaults.guard", "user")
	}
}
