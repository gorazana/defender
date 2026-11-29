package controllers

import (
	"context"
	"errors"
	"testing"

	"github.com/goravel/framework/foundation"
	mocksfoundation "github.com/goravel/framework/mocks/foundation"
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/http/props"
)

type accountAPICredentials struct{ corecontracts.APICredentials }
type accountAPISettings struct {
	key, value string
	err        error
}

func (s accountAPISettings) Effective(_ context.Context, key string) (corecontracts.SettingValue, error) {
	if key != s.key {
		return corecontracts.SettingValue{}, errors.New("unexpected realm setting")
	}
	return corecontracts.SettingValue{Key: key, Value: s.value}, s.err
}

func TestAccountAPILinksRespectOptionalCapabilityAndRealmSettings(t *testing.T) {
	for _, tc := range []struct {
		name              string
		installed, tenant bool
		value             string
		settingError      bool
		personal          string
	}{
		{name: "capability absent"},
		{name: "platform disabled", installed: true, value: "false"},
		{name: "platform enabled", installed: true, value: "true", personal: "/account/api-tokens"},
		{name: "tenant disabled", installed: true, tenant: true, value: "false"},
		{name: "tenant enabled", installed: true, tenant: true, value: "true", personal: "/account/api-tokens"},
		{name: "unreadable setting", installed: true, tenant: true, settingError: true},
		{name: "malformed setting", installed: true, tenant: true, value: "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := foundation.App
			app := mocksfoundation.NewApplication(t)
			foundation.App = app
			t.Cleanup(func() { foundation.App = original })
			var reference string
			if tc.installed {
				app.EXPECT().Make(corecontracts.APICredentialsBinding).Return(accountAPICredentials{}, nil).Once()
				key := "api.platform_tokens.personal_enabled"
				if tc.tenant {
					key = "api.tokens.personal_enabled"
				}
				reader := accountAPISettings{key: key, value: tc.value}
				if tc.settingError {
					reader.err = errors.New("unavailable")
				}
				app.EXPECT().Make(corecontracts.SettingsReaderBinding).Return(reader, nil).Once()
				reference = "/api-reference"
			} else {
				app.EXPECT().Make(corecontracts.APICredentialsBinding).Return(nil, errors.New("not installed")).Once()
			}
			ctx := context.Background()
			if tc.tenant {
				ctx = corecontracts.WithTenantScope(ctx, corecontracts.TenantScope{TenantID: 1, Connection: "synthetic"})
			}
			security := props.AccountSecurity{}
			accountAPILinks(ctx, &security)
			if security.PersonalTokensURL != tc.personal || security.APIReferenceURL != reference {
				t.Fatalf("URLs personal=%q reference=%q; want personal=%q reference=%q", security.PersonalTokensURL, security.APIReferenceURL, tc.personal, reference)
			}
		})
	}
}
