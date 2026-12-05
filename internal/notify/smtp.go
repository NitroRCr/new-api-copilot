package notify

import (
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"time"

	"new-api-copilot/internal/db"
	"new-api-copilot/internal/settings"
)

type Service struct {
	store *db.Store
	sm    *settings.Manager
}

func NewService(store *db.Store, sm *settings.Manager) *Service {
	return &Service{store: store, sm: sm}
}

type AlertInput struct {
	Category string // risk | monitor | balance | system
	DedupKey string
	Severity string // info | warning | critical
	Title    string
	Body     string
}

func (s *Service) Emit(input AlertInput) (int64, bool, error) {
	now := time.Now().Unix()
	cfg := s.sm.Get().SMTP
	cooldownSec := int64(cfg.CooldownM) * 60
	if cooldownSec <= 0 {
		cooldownSec = 1800
	}

	var lastSent int64
	_ = s.store.DB.QueryRow(
		`SELECT COALESCE(MAX(created_at), 0) FROM alerts WHERE dedup_key = ? AND notified = 1`,
		input.DedupKey,
	).Scan(&lastSent)

	shouldNotify := cfg.Enabled && (now-lastSent >= cooldownSec)
	notified := 0
	var sendErr error
	if shouldNotify {
		if err := s.SendEmail(fmt.Sprintf("[%s] %s", strings.ToUpper(input.Severity), input.Title), input.Body); err != nil {
			sendErr = err
		} else {
			notified = 1
		}
	}

	res, err := s.store.DB.Exec(
		`INSERT INTO alerts(category, dedup_key, severity, title, body, status, notified, created_at)
		 VALUES(?, ?, ?, ?, ?, 'open', ?, ?)`,
		input.Category, input.DedupKey, input.Severity, input.Title, input.Body, notified, now,
	)
	if err != nil {
		return 0, false, err
	}
	id, _ := res.LastInsertId()
	return id, notified == 1, sendErr
}

func (s *Service) SendEmail(subject, body string) error {
	cfg := s.sm.Get().SMTP
	if cfg.Host == "" || cfg.Port <= 0 || cfg.From == "" || cfg.To == "" {
		return fmt.Errorf("smtp is not fully configured")
	}

	recipients := splitRecipients(cfg.To)
	if len(recipients) == 0 {
		return fmt.Errorf("smtp recipients are empty")
	}

	encodedSubject := "=?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte(subject)) + "?="
	msg := strings.Join([]string{
		"From: " + cfg.From,
		"To: " + strings.Join(recipients, ", "),
		"Subject: " + encodedSubject,
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=UTF-8",
		"Date: " + time.Now().Format(time.RFC1123Z),
		"",
		body,
	}, "\r\n")

	addr := fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)
	var auth smtp.Auth
	if cfg.Username != "" {
		auth = smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
	}

	if cfg.UseTLS && cfg.Port == 465 {
		return sendImplicitTLS(addr, cfg.Host, auth, cfg.From, recipients, []byte(msg))
	}
	return sendStartTLS(addr, cfg.Host, auth, cfg.From, recipients, []byte(msg), cfg.UseTLS)
}

func sendImplicitTLS(addr, host string, auth smtp.Auth, from string, to []string, msg []byte) error {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 15 * time.Second}, "tcp", addr, &tls.Config{ServerName: host})
	if err != nil {
		return err
	}
	defer conn.Close()

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer client.Quit()
	return finishSMTP(client, auth, from, to, msg)
}

func sendStartTLS(addr, host string, auth smtp.Auth, from string, to []string, msg []byte, useTLS bool) error {
	conn, err := net.DialTimeout("tcp", addr, 15*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer client.Quit()

	if useTLS {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(&tls.Config{ServerName: host}); err != nil {
				return err
			}
		}
	}
	return finishSMTP(client, auth, from, to, msg)
}

func finishSMTP(client *smtp.Client, auth smtp.Auth, from string, to []string, msg []byte) error {
	if auth != nil {
		if err := client.Auth(auth); err != nil {
			return err
		}
	}
	if err := client.Mail(from); err != nil {
		return err
	}
	for _, rcpt := range to {
		if err := client.Rcpt(rcpt); err != nil {
			return err
		}
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	return w.Close()
}

func splitRecipients(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
