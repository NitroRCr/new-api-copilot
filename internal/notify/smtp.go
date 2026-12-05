package notify

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"fmt"
	"log"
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

	claimed := false
	if cfg.Enabled {
		ok, err := s.claimCooldown(input.DedupKey, now, cooldownSec)
		if err != nil {
			log.Printf("[notify] cooldown claim failed for %s: %v", input.DedupKey, err)
		} else {
			claimed = ok
		}
	}

	notified := 0
	var sendErr error
	if claimed {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		err := SendEmailWithConfig(ctx, cfg, fmt.Sprintf("[%s] %s", strings.ToUpper(input.Severity), input.Title), input.Body)
		cancel()
		if err != nil {
			sendErr = err
			log.Printf("[notify] smtp send failed for %s: %v", input.DedupKey, err)
			// Release cooldown claim so a retry can deliver once SMTP recovers.
			_, _ = s.store.DB.Exec(`DELETE FROM alert_cooldowns WHERE dedup_key = ? AND last_sent_at = ?`, input.DedupKey, now)
		} else {
			notified = 1
		}
	}

	body := input.Body
	if sendErr != nil {
		body += fmt.Sprintf("\n\n[邮件发送失败: %v]", sendErr)
	}

	res, err := s.store.DB.Exec(
		`INSERT INTO alerts(category, dedup_key, severity, title, body, status, notified, created_at)
		 VALUES(?, ?, ?, ?, ?, 'open', ?, ?)`,
		input.Category, input.DedupKey, input.Severity, input.Title, body, notified, now,
	)
	if err != nil {
		return 0, false, err
	}
	id, _ := res.LastInsertId()
	return id, notified == 1, sendErr
}

// claimCooldown atomically checks and reserves the cooldown slot in one transaction.
func (s *Service) claimCooldown(dedupKey string, now, cooldownSec int64) (bool, error) {
	tx, err := s.store.DB.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var lastSent int64
	err = tx.QueryRow(`SELECT last_sent_at FROM alert_cooldowns WHERE dedup_key = ?`, dedupKey).Scan(&lastSent)
	if err != nil && err != sql.ErrNoRows {
		return false, err
	}
	if err == nil && now-lastSent < cooldownSec {
		return false, nil
	}
	if _, err := tx.Exec(
		`INSERT INTO alert_cooldowns(dedup_key, last_sent_at) VALUES(?, ?)
		 ON CONFLICT(dedup_key) DO UPDATE SET last_sent_at = excluded.last_sent_at`,
		dedupKey, now,
	); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Service) SendEmail(ctx context.Context, subject, body string) error {
	return SendEmailWithConfig(ctx, s.sm.Get().SMTP, subject, body)
}

func SendEmailWithConfig(ctx context.Context, cfg settings.SMTPSettings, subject, body string) error {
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

	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(20 * time.Second)
	}

	addr := fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)
	var auth smtp.Auth
	if cfg.Username != "" {
		auth = smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
	}

	if cfg.UseTLS && cfg.Port == 465 {
		return sendImplicitTLS(ctx, deadline, addr, cfg.Host, auth, cfg.From, recipients, []byte(msg))
	}
	return sendStartTLS(ctx, deadline, addr, cfg.Host, auth, cfg.From, recipients, []byte(msg), cfg.UseTLS)
}

func sendImplicitTLS(ctx context.Context, deadline time.Time, addr, host string, auth smtp.Auth, from string, to []string, msg []byte) error {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: time.Until(deadline)},
		Config:    &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer client.Quit()
	return finishSMTP(client, auth, from, to, msg)
}

func sendStartTLS(ctx context.Context, deadline time.Time, addr, host string, auth smtp.Auth, from string, to []string, msg []byte, requireTLS bool) error {
	dialer := &net.Dialer{Timeout: time.Until(deadline)}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer client.Quit()

	if requireTLS {
		ok, _ := client.Extension("STARTTLS")
		if !ok {
			return fmt.Errorf("smtp server %s does not advertise STARTTLS while TLS is required", addr)
		}
		if err := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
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
