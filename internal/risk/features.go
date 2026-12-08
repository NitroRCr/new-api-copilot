package risk

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"new-api-copilot/internal/db"
	"new-api-copilot/internal/newapi"
)

var disposableDomains = map[string]struct{}{
	"tempmail.com": {}, "temp-mail.org": {}, "guerrillamail.com": {}, "guerrillamail.info": {},
	"10minutemail.com": {}, "10minutemail.net": {}, "mailinator.com": {}, "yopmail.com": {},
	"yopmail.fr": {}, "throwawaymail.com": {}, "sharklasers.com": {}, "trashmail.com": {},
	"dispostable.com": {}, "maildrop.cc": {}, "getnada.com": {}, "mohmal.com": {},
	"emailondeck.com": {}, "fakeinbox.com": {}, "mintemail.com": {}, "tempinbox.com": {},
	"moakt.com": {}, "mailnesia.com": {}, "linshiyouxiang.net": {}, "bccto.me": {},
	"chacuo.net": {}, "027168.com": {}, "snapmail.cc": {}, "tmpmail.org": {},
	"tmpmail.net": {}, "internxt.com": {}, "mail.tm": {}, "mail.gw": {},
	"duck.com": {}, "simplelogin.com": {}, "anonaddy.com": {}, "addy.io": {},
	"relay.firefox.com": {}, "privaterelay.appleid.com": {}, "cock.li": {},
}

type GitHubProfile struct {
	ID          string `json:"id"`
	Login       string `json:"login"`
	CreatedAt   string `json:"created_at"`
	AccountDays int    `json:"account_days"`
	PublicRepos int    `json:"public_repos"`
	Followers   int    `json:"followers"`
	Source      string `json:"source"` // api | cache | id_estimate
}

type Features struct {
	EmailDomain      string         `json:"email_domain"`
	NormalizedEmail  string         `json:"normalized_email"`
	IsDisposableMail bool           `json:"is_disposable_email"`
	HasEmailAlias    bool           `json:"has_email_alias"`
	GmailDotCount    int            `json:"gmail_dot_count"`
	UsernameEntropy  float64        `json:"username_entropy"`
	UsernameGibberish bool          `json:"username_gibberish"`
	GitHub           *GitHubProfile `json:"github,omitempty"`
	IPs              []string       `json:"ips"`
	Subnets          []string       `json:"subnets"`
	UserAgents       []string       `json:"user_agents"`
	TokenNames       []string       `json:"token_names"`
	Models           []string       `json:"models"`
	InviterID        int            `json:"inviter_id"`
	RuleSignals      []string       `json:"rule_signals"`
}

type Relations struct {
	SharedIPUsers          []int `json:"shared_ip_users"`
	SharedIPAbuse          []int `json:"shared_ip_abuse"`
	SharedSubnetUsers      []int `json:"shared_subnet_users"`
	SharedSubnetAbuse      []int `json:"shared_subnet_abuse"`
	SharedNormEmailUsers   []int `json:"shared_norm_email_users"`
	SharedNormEmailAbuse   []int `json:"shared_norm_email_abuse"`
	SharedEmailDomainAbuse []int `json:"shared_email_domain_abuse"`
	SharedUAUsers          []int `json:"shared_ua_users"`
	SharedUAAbuse          []int `json:"shared_ua_abuse"`
}

func NormalizeEmail(raw string) (normalized, domain string, hasAlias bool, gmailDots int) {
	email := strings.ToLower(strings.TrimSpace(raw))
	parts := strings.SplitN(email, "@", 2)
	if len(parts) != 2 {
		return email, "", false, 0
	}
	local, dom := parts[0], parts[1]
	if idx := strings.IndexByte(local, '+'); idx >= 0 {
		hasAlias = true
		local = local[:idx]
	}
	if dom == "googlemail.com" {
		dom = "gmail.com"
	}
	if dom == "gmail.com" {
		gmailDots = strings.Count(local, ".")
		local = strings.ReplaceAll(local, ".", "")
	}
	return local + "@" + dom, dom, hasAlias, gmailDots
}

func IsDisposableDomain(domain string) bool {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return false
	}
	if _, ok := disposableDomains[domain]; ok {
		return true
	}
	parts := strings.Split(domain, ".")
	if len(parts) > 2 {
		root := parts[len(parts)-2] + "." + parts[len(parts)-1]
		if _, ok := disposableDomains[root]; ok {
			return true
		}
	}
	return false
}

func IPSubnet(ipStr string) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
	}
	return ip.Mask(net.CIDRMask(48, 128)).String() + "/48"
}

func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[rune]int)
	var total int
	for _, r := range s {
		freq[r]++
		total++
	}
	var ent float64
	for _, c := range freq {
		p := float64(c) / float64(total)
		ent -= p * math.Log2(p)
	}
	return math.Round(ent*100) / 100
}

func LooksGibberish(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 6 {
		return false
	}
	var digits, letters, vowels, upper, lower int
	for _, r := range s {
		switch {
		case unicode.IsDigit(r):
			digits++
		case unicode.IsLetter(r):
			letters++
			if unicode.IsUpper(r) {
				upper++
			} else {
				lower++
			}
			switch unicode.ToLower(r) {
			case 'a', 'e', 'i', 'o', 'u':
				vowels++
			}
		}
	}
	if letters == 0 && digits >= 6 {
		return true
	}
	if letters >= 6 && vowels == 0 {
		return true
	}
	if letters >= 8 && float64(vowels)/float64(letters) < 0.15 {
		return true
	}
	if upper >= 3 && lower >= 3 && digits >= 2 && ShannonEntropy(s) >= 3.3 {
		return true
	}
	return false
}

func FetchGitHubProfile(ctx context.Context, store *db.Store, githubID, apiToken string, useAPI bool) *GitHubProfile {
	githubID = strings.TrimSpace(githubID)
	if githubID == "" {
		return nil
	}

	var login, createdAt string
	var repos, followers int
	var fetchedAt int64
	err := store.DB.QueryRow(
		`SELECT login, created_at, public_repos, followers, fetched_at FROM github_user_cache WHERE github_id = ?`,
		githubID,
	).Scan(&login, &createdAt, &repos, &followers, &fetchedAt)
	if err == nil && time.Now().Unix()-fetchedAt < 7*86400 {
		return &GitHubProfile{
			ID:          githubID,
			Login:       login,
			CreatedAt:   createdAt,
			AccountDays: parseAccountDays(createdAt),
			PublicRepos: repos,
			Followers:   followers,
			Source:      "cache",
		}
	}

	if useAPI {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/user/"+githubID, nil)
		if err == nil {
			req.Header.Set("Accept", "application/vnd.github+json")
			req.Header.Set("User-Agent", "new-api-copilot")
			if apiToken != "" {
				req.Header.Set("Authorization", "Bearer "+apiToken)
			}
			client := &http.Client{Timeout: 8 * time.Second}
			resp, err := client.Do(req)
			if err == nil {
				defer resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					var payload struct {
						Login       string `json:"login"`
						CreatedAt   string `json:"created_at"`
						PublicRepos int    `json:"public_repos"`
						Followers   int    `json:"followers"`
					}
					if json.NewDecoder(resp.Body).Decode(&payload) == nil && payload.CreatedAt != "" {
						_, _ = store.DB.Exec(
							`INSERT INTO github_user_cache(github_id, login, created_at, public_repos, followers, fetched_at)
							 VALUES(?, ?, ?, ?, ?, ?)
							 ON CONFLICT(github_id) DO UPDATE SET login=excluded.login, created_at=excluded.created_at,
							 public_repos=excluded.public_repos, followers=excluded.followers, fetched_at=excluded.fetched_at`,
							githubID, payload.Login, payload.CreatedAt, payload.PublicRepos, payload.Followers, time.Now().Unix(),
						)
						return &GitHubProfile{
							ID:          githubID,
							Login:       payload.Login,
							CreatedAt:   payload.CreatedAt,
							AccountDays: parseAccountDays(payload.CreatedAt),
							PublicRepos: payload.PublicRepos,
							Followers:   payload.Followers,
							Source:      "api",
						}
					}
				}
			}
		}
	}

	// Fallback: estimate rough age from auto-incrementing GitHub numeric ID.
	idNum, _ := strconv.ParseInt(githubID, 10, 64)
	estDays := 365
	if idNum >= 200_000_000 {
		estDays = 14
	} else if idNum >= 180_000_000 {
		estDays = 90
	}
	return &GitHubProfile{
		ID:          githubID,
		AccountDays: estDays,
		Source:      "id_estimate",
	}
}

func parseAccountDays(rfc3339 string) int {
	t, err := time.Parse(time.RFC3339, rfc3339)
	if err != nil {
		return -1
	}
	days := int(time.Since(t).Hours() / 24)
	if days < 0 {
		return 0
	}
	return days
}

func ExtractFeatures(
	ctx context.Context,
	store *db.Store,
	user newapi.User,
	audits []newapi.AuditLog,
	logs []newapi.UsageLog,
	ghToken string,
	useGHAPI bool,
) Features {
	normEmail, domain, hasAlias, gmailDots := NormalizeEmail(user.Email)

	ipSet := make(map[string]struct{})
	subnetSet := make(map[string]struct{})
	uaSet := make(map[string]struct{})
	tokenSet := make(map[string]struct{})
	modelSet := make(map[string]struct{})

	for _, a := range audits {
		if ip := strings.TrimSpace(a.IP); ip != "" {
			ipSet[ip] = struct{}{}
			if sub := IPSubnet(ip); sub != "" {
				subnetSet[sub] = struct{}{}
			}
		}
		if ua := strings.TrimSpace(a.UserAgent); ua != "" {
			uaSet[ua] = struct{}{}
		}
	}
	for _, l := range logs {
		if ip := strings.TrimSpace(l.IP); ip != "" {
			ipSet[ip] = struct{}{}
			if sub := IPSubnet(ip); sub != "" {
				subnetSet[sub] = struct{}{}
			}
		}
		if tn := strings.TrimSpace(l.TokenName); tn != "" {
			tokenSet[tn] = struct{}{}
		}
		if mn := strings.TrimSpace(l.ModelName); mn != "" {
			modelSet[mn] = struct{}{}
		}
	}

	f := Features{
		EmailDomain:       domain,
		NormalizedEmail:   normEmail,
		IsDisposableMail:  IsDisposableDomain(domain),
		HasEmailAlias:     hasAlias,
		GmailDotCount:     gmailDots,
		UsernameEntropy:   ShannonEntropy(user.Username),
		UsernameGibberish: LooksGibberish(user.Username),
		GitHub:            FetchGitHubProfile(ctx, store, user.GitHubID, ghToken, useGHAPI),
		IPs:               mapKeys(ipSet, 10),
		Subnets:           mapKeys(subnetSet, 10),
		UserAgents:        mapKeys(uaSet, 5),
		TokenNames:        mapKeys(tokenSet, 10),
		Models:            mapKeys(modelSet, 10),
		InviterID:         user.InviterID,
	}
	return f
}

func ScoreRules(f *Features, rel Relations) int {
	score := 0
	var signals []string

	if f.IsDisposableMail {
		score += 45
		signals = append(signals, "disposable_email:"+f.EmailDomain)
	}
	if f.HasEmailAlias {
		score += 20
		signals = append(signals, "email_plus_alias")
	}
	if f.GmailDotCount >= 3 {
		score += 25
		signals = append(signals, fmt.Sprintf("gmail_many_dots:%d", f.GmailDotCount))
	}
	if f.UsernameGibberish {
		score += 15
		signals = append(signals, "gibberish_username")
	}
	for _, tn := range f.TokenNames {
		if LooksGibberish(tn) {
			score += 10
			signals = append(signals, "gibberish_token_name:"+tn)
			break
		}
	}
	if f.GitHub != nil && f.GitHub.AccountDays >= 0 {
		if f.GitHub.AccountDays <= 7 {
			score += 35
			signals = append(signals, fmt.Sprintf("github_very_new:%dd", f.GitHub.AccountDays))
		} else if f.GitHub.AccountDays <= 30 {
			score += 20
			signals = append(signals, fmt.Sprintf("github_new:%dd", f.GitHub.AccountDays))
		}
		if f.GitHub.Source != "id_estimate" && f.GitHub.PublicRepos == 0 && f.GitHub.Followers == 0 && f.GitHub.AccountDays <= 60 {
			score += 15
			signals = append(signals, "github_empty_profile")
		}
	}
	if len(rel.SharedNormEmailAbuse) > 0 {
		score += 65
		signals = append(signals, fmt.Sprintf("same_normalized_email_with_abuse:%d", len(rel.SharedNormEmailAbuse)))
	} else if len(rel.SharedNormEmailUsers) > 0 {
		score += 50
		signals = append(signals, fmt.Sprintf("same_normalized_email:%d", len(rel.SharedNormEmailUsers)))
	}
	if len(rel.SharedIPAbuse) > 0 {
		score += 45
		signals = append(signals, fmt.Sprintf("shared_ip_with_abuse:%d", len(rel.SharedIPAbuse)))
	} else if len(rel.SharedIPUsers) > 0 {
		score += 25
		signals = append(signals, fmt.Sprintf("shared_ip_users:%d", len(rel.SharedIPUsers)))
	}
	if len(rel.SharedSubnetAbuse) > 0 {
		score += 25
		signals = append(signals, fmt.Sprintf("shared_subnet_with_abuse:%d", len(rel.SharedSubnetAbuse)))
	}
	if len(rel.SharedUAAbuse) > 0 && len(rel.SharedSubnetUsers) > 0 {
		score += 15
		signals = append(signals, "shared_ua_and_subnet_with_abuse")
	}

	if score > 100 {
		score = 100
	}
	f.RuleSignals = signals
	return score
}

func mapKeys(m map[string]struct{}, limit int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
		if len(out) >= limit {
			break
		}
	}
	return out
}
