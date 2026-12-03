package providers

import (
	"github.com/gorazana/core/contracts/notify"
	"github.com/gorazana/core/kernel/extension"
)

// notificationMessage keeps Access's current message metadata private until
// the notification mechanism defines its runtime consumption in step 17.
type notificationMessage struct {
	declaration notify.Type
	category    string
	channels    []string
	body, link  string
}

func notificationMessages() []notificationMessage {
	return []notificationMessage{
		{declaration: notify.Type{Name: "access.password_changed", Label: "access.notice_password_changed_title"}, category: "security", channels: []string{"email"}, body: "access.notice_password_changed_body", link: "/account"},
		{declaration: notify.Type{Name: "access.two_factor_changed", Label: "access.notice_two_factor_changed_title"}, category: "security", channels: []string{"email"}, body: "access.notice_two_factor_changed_body", link: "/account/two-factor"},
	}
}

func registerNotifications(r extension.Registrar) {
	for _, message := range notificationMessages() {
		notify.Types.Add(r, message.declaration)
	}
}
