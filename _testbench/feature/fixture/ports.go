// Package fixture supplies optional contract adapters for the generated test host.
// Authentication, tenant scopes, and the effects recorded here use production code.
package fixture

import (
	"context"
	"errors"
	"maps"
	"sync"

	"github.com/goravel/framework/contracts/foundation"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/kernel/scope"
)

func bind(app foundation.Application, key string, value any) {
	app.Singleton(key, func(foundation.Application) (any, error) { return value, nil })
}

// Mail records the actual messages produced by account recovery and invitations.
// Sends happen in background goroutines, so reads return synchronized snapshots.
type Mail struct {
	mu   sync.RWMutex
	sent []corecontracts.SentMail
}

var (
	_ corecontracts.Mailer  = (*Mail)(nil)
	_ corecontracts.MailLog = (*Mail)(nil)
)

func InstallMail(app foundation.Application) *Mail {
	mail := &Mail{}
	bind(app, corecontracts.MailerBinding, mail)
	return mail
}

func (m *Mail) Send(ctx context.Context, to, subject, text string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, corecontracts.SentMail{To: to, Subject: subject, Text: text})
	return nil
}

func (m *Mail) Sent() []corecontracts.SentMail {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]corecontracts.SentMail(nil), m.sent...)
}

// Audit records each event exactly as Defender emits it, including its trusted
// tenant scope. It deliberately does not redact fields: tests must catch secrets
// passed to the audit boundary even when the Audit module is not installed.
type Audit struct {
	mu     sync.RWMutex
	events []corecontracts.AuditEvent
}

var _ corecontracts.AuditWriter = (*Audit)(nil)

func InstallAudit(app foundation.Application) *Audit {
	audit := &Audit{}
	bind(app, corecontracts.AuditWriterBinding, audit)
	return audit
}

func tenantID(ctx context.Context) uint {
	tenant := scope.From(ctx).Tenant
	return uint(tenant)
}

func copyEvent(event corecontracts.AuditEvent) corecontracts.AuditEvent {
	event.Changes = append([]corecontracts.AuditChange(nil), event.Changes...)
	event.Metadata = maps.Clone(event.Metadata)
	if event.OnBehalfOf != nil {
		actor := *event.OnBehalfOf
		event.OnBehalfOf = &actor
	}
	return event
}

func (a *Audit) Record(ctx context.Context, event corecontracts.AuditEvent) error {
	event.TenantID = tenantID(ctx)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, copyEvent(event))
	return nil
}

func (a *Audit) Events(tenant uint, eventType string) []corecontracts.AuditEvent {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var events []corecontracts.AuditEvent
	for _, event := range a.events {
		if event.TenantID == tenant && event.Type == eventType {
			events = append(events, copyEvent(event))
		}
	}
	return events
}

type scopedNotice struct {
	tenant uint
	notice corecontracts.Notice
}

// Notifications captures the real security notices and their scoped recipients.
type Notifications struct {
	mu   sync.RWMutex
	sent []scopedNotice
}

var _ corecontracts.Notifier = (*Notifications)(nil)

func InstallNotifications(app foundation.Application) *Notifications {
	notifier := &Notifications{}
	bind(app, corecontracts.NotifierBinding, notifier)
	return notifier
}

func copyNotice(notice corecontracts.Notice) corecontracts.Notice {
	notice.Recipients = append([]uint(nil), notice.Recipients...)
	notice.Params = maps.Clone(notice.Params)
	if notice.Evidence != nil {
		evidence := *notice.Evidence
		notice.Evidence = &evidence
	}
	return notice
}

func (n *Notifications) Notify(ctx context.Context, notice corecontracts.Notice) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sent = append(n.sent, scopedNotice{tenant: tenantID(ctx), notice: copyNotice(notice)})
	return nil
}

// No external deliveries are scheduled by this recorder.
func (*Notifications) Cancel(context.Context, string) error { return nil }

func (n *Notifications) ForRecipient(tenant, user uint, noticeType string) []corecontracts.Notice {
	n.mu.RLock()
	defer n.mu.RUnlock()
	var notices []corecontracts.Notice
	for _, sent := range n.sent {
		if sent.tenant != tenant || sent.notice.Type != noticeType {
			continue
		}
		for _, recipient := range sent.notice.Recipients {
			if recipient == user {
				notices = append(notices, copyNotice(sent.notice))
				break
			}
		}
	}
	return notices
}

// Settings holds explicitly configured tenant policy. Unknown keys and platform
// reads retain Core's normal configuration fallbacks.
type Settings struct {
	mu     sync.RWMutex
	values map[uint]map[string]string
}

var _ corecontracts.SettingsReader = (*Settings)(nil)

func InstallSettings(app foundation.Application) *Settings {
	settings := &Settings{values: make(map[uint]map[string]string)}
	bind(app, corecontracts.SettingsReaderBinding, settings)
	return settings
}

func (s *Settings) Set(ctx context.Context, key, value string) error {
	tenant := tenantID(ctx)
	if tenant == 0 {
		return errors.New("fixture policy requires a tenant scope")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values[tenant] == nil {
		s.values[tenant] = make(map[string]string)
	}
	s.values[tenant][key] = value
	return nil
}

func (s *Settings) Effective(ctx context.Context, key string) (corecontracts.SettingValue, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	value, ok := s.values[tenantID(ctx)][key]
	if !ok {
		return corecontracts.SettingValue{}, corecontracts.ErrSettingUnknown
	}
	return corecontracts.SettingValue{Key: key, Value: value, Source: corecontracts.SettingTenant}, nil
}
