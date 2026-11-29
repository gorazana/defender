package config

import "github.com/gorazana/core/facades"

func Register() {
	config := facades.ConfigFor("access")
	config.Add("access.registration_enabled", config.Env("AUTH_REGISTRATION_ENABLED", false))
	config.Add("auth", map[string]any{
		"defaults": map[string]any{
			"guard": "user",
		},
		"guards": map[string]any{
			"tenant": map[string]any{"driver": "tenant-session", "provider": "tenant"},
			"user": map[string]any{
				"driver":   "session",
				"provider": "user",
			},
		},
		"providers": map[string]any{
			"tenant": map[string]any{"driver": "tenant"},
			"user": map[string]any{
				"driver": "orm",
			},
		},
	})
}
