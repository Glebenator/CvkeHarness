// Defines and validates webhook notification settings.

package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

type NotificationsConfig struct {
	Webhook *WebhookConfig `yaml:"webhook,omitempty"`
}

type WebhookConfig struct {
	URL       string    `yaml:"url"`
	SecretRef SecretRef `yaml:"secret_ref,omitempty"`
}

func (w *WebhookConfig) validate() error {
	u, err := url.Parse(w.URL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return errors.New("url must be an absolute webhook URL without credentials or fragments")
	}
	loopback := strings.EqualFold(u.Hostname(), "localhost") || net.ParseIP(u.Hostname()).IsLoopback()
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return errors.New("url requires HTTPS except on loopback")
	}
	if err := w.SecretRef.Validate(); err != nil {
		return fmt.Errorf("secret_ref: %w", err)
	}
	return nil
}
