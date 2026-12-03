package providers

import (
	"github.com/gorazana/core/contracts/settings"
	"github.com/gorazana/core/kernel/extension"
	"github.com/gorazana/defender/security"
)

func registerSecuritySettings(r extension.Registrar) {
	settings.Definitions.Add(r, settings.Definition{
		Key: security.TwoFactorRequiredSetting, Type: settings.TypeBool, Default: false,
		Levels: []string{"installation", "tenant"}, Edit: "access.security_policy.manage",
	}, settings.Definition{
		Key: security.TwoFactorRolesSetting, Type: settings.TypeString, Default: "",
		Levels: []string{"installation", "tenant"}, Edit: "access.security_policy.manage",
		Validate: settings.Length(0, 500),
	})
}
