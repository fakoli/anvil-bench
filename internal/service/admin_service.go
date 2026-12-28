package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fakoli/anvil-bench/internal/api"
	"github.com/fakoli/anvil-bench/internal/db"
	"github.com/fakoli/anvil-bench/internal/provisioner"
)

const (
	// DefaultAuthOrigin is the synthetic fallback Authelia/Connect authentication origin.
	DefaultAuthOrigin = "https://auth.example.test"

	// DefaultPasswordSetupSubject is the default RFC 5322 Subject for password-setup mail.
	DefaultPasswordSetupSubject = "Set up your Anvil Bench account password"

	// DefaultSMTPTimeout bounds outbound password-setup email dispatch.
	DefaultSMTPTimeout = 10 * time.Second

	// DefaultIdentitySyncTimeout bounds external Authelia/Anvil Connect sync invocations.
	DefaultIdentitySyncTimeout = 15 * time.Second

	maxEmailSubjectRunes = 256
	maxHeaderValueRunes  = 512
)

var (
	// ErrEmailHeaderInjection indicates a CR, LF, NUL, or control character was rejected
	// in an email envelope or header field.
	ErrEmailHeaderInjection = errors.New("service: email header injection rejected")

	reAdminUsername = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,31}$`)
	reAdminGrant    = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]{0,63}$`)
	reHeaderName    = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

	reservedEmailHeaders = map[string]struct{}{
		"from":                      {},
		"to":                        {},
		"cc":                        {},
		"bcc":                       {},
		"subject":                   {},
		"date":                      {},
		"mime-version":              {},
		"content-type":              {},
		"content-transfer-encoding": {},
	}
)

// IdentityUserSync describes an Authelia + Anvil Connect user/grant sync request.
type IdentityUserSync struct {
	PrincipalID string   `json:"principal_id"`
	Username    string   `json:"username"`
	Email       string   `json:"email,omitempty"`
	Role        string   `json:"role"`
	Grants      []string `json:"grants"`
	Disabled    bool     `json:"disabled"`
}

// IdentitySyncer synchronizes user accounts and application grants with
// Authelia and Anvil Connect.
type IdentitySyncer interface {
	SyncUser(ctx context.Context, user IdentityUserSync) error
	DeleteUser(ctx context.Context, principalID, username string) error
}

// CommandRunnerFunc executes a subprocess binary directly without a shell.
type CommandRunnerFunc func(ctx context.Context, name string, args []string, stdin []byte) error

// CommandIdentitySyncer synchronizes user accounts and application grants with
// Authelia and Anvil Connect via explicit non-shell binaries receiving JSON on stdin.
type CommandIdentitySyncer struct {
	// AutheliaSyncBinary and AutheliaSyncArgs invoke the operator's Authelia user sync CLI.
	AutheliaSyncBinary string
	AutheliaSyncArgs   []string

	// ConnectSyncBinary and ConnectSyncArgs invoke the operator's Anvil Connect grant sync CLI.
	ConnectSyncBinary string
	ConnectSyncArgs   []string

	// Timeout bounds each external sync command (default 15s).
	Timeout time.Duration

	// Runner optionally overrides subprocess execution for deterministic offline testing.
	Runner CommandRunnerFunc
}

var _ IdentitySyncer = (*CommandIdentitySyncer)(nil)

// SyncUser synchronizes a user's Authelia account and Anvil Connect grants.
func (c *CommandIdentitySyncer) SyncUser(ctx context.Context, user IdentityUserSync) error {
	if c == nil {
		return nil
	}
	if !db.IsValidPrincipalID(user.PrincipalID) {
		return fmt.Errorf("%w: invalid principal_id for identity sync", api.ErrInvalidInput)
	}
	if !reAdminUsername.MatchString(user.Username) {
		return fmt.Errorf("%w: invalid username for identity sync", api.ErrInvalidInput)
	}
	if user.Email != "" {
		if err := ValidateEmailAddress(user.Email); err != nil {
			return err
		}
	}

	payload, err := json.Marshal(struct {
		Operation string           `json:"operation"`
		User      IdentityUserSync `json:"user"`
	}{
		Operation: "upsert",
		User:      user,
	})
	if err != nil {
		return fmt.Errorf("marshal identity sync payload: %w", err)
	}

	if err := c.runTarget(ctx, c.AutheliaSyncBinary, c.AutheliaSyncArgs, payload); err != nil {
		return fmt.Errorf("authelia sync failed: %w", err)
	}
	if err := c.runTarget(ctx, c.ConnectSyncBinary, c.ConnectSyncArgs, payload); err != nil {
		return fmt.Errorf("anvil-connect grant sync failed: %w", err)
	}
	return nil
}

// DeleteUser removes a user's Authelia account and Anvil Connect grants.
func (c *CommandIdentitySyncer) DeleteUser(ctx context.Context, principalID, username string) error {
	if c == nil {
		return nil
	}
	if !db.IsValidPrincipalID(principalID) {
		return fmt.Errorf("%w: invalid principal_id for identity delete", api.ErrInvalidInput)
	}
	if username != "" && !reAdminUsername.MatchString(username) {
		return fmt.Errorf("%w: invalid username for identity delete", api.ErrInvalidInput)
	}

	payload, err := json.Marshal(struct {
		Operation   string `json:"operation"`
		PrincipalID string `json:"principal_id"`
		Username    string `json:"username,omitempty"`
	}{
		Operation:   "delete",
		PrincipalID: principalID,
		Username:    username,
	})
	if err != nil {
		return fmt.Errorf("marshal identity delete payload: %w", err)
	}

	if err := c.runTarget(ctx, c.ConnectSyncBinary, c.ConnectSyncArgs, payload); err != nil {
		return fmt.Errorf("anvil-connect delete sync failed: %w", err)
	}
	if err := c.runTarget(ctx, c.AutheliaSyncBinary, c.AutheliaSyncArgs, payload); err != nil {
		return fmt.Errorf("authelia delete sync failed: %w", err)
	}
	return nil
}

func (c *CommandIdentitySyncer) runTarget(ctx context.Context, binary string, args []string, stdin []byte) error {
	bin := strings.TrimSpace(binary)
	if bin == "" {
		return nil
	}
	if hasControlChars(bin) || strings.ContainsAny(bin, " \t") {
		return fmt.Errorf("%w: invalid sync command binary", api.ErrInvalidConfig)
	}
	for _, a := range args {
		if hasControlChars(a) {
			return fmt.Errorf("%w: sync command argument contains control characters", api.ErrInvalidConfig)
		}
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultIdentitySyncTimeout
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if c.Runner != nil {
		return c.Runner(runCtx, bin, cloneStrings(args), stdin)
	}

	cmd := exec.CommandContext(runCtx, bin, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	// Intentionally discard raw stdout/stderr in returned error so downstream tools
	// cannot accidentally echo tokens or passwords into API error responses.
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("sync command exited with error")
	}
	return nil
}

// PasswordSetupEmail holds validated envelope and template fields for first-time password setup.
type PasswordSetupEmail struct {
	From         string
	To           string
	Subject      string
	Username     string
	AuthOrigin   string
	PublicOrigin string
	ExtraHeaders map[string]string
}

// PasswordSetupMailer dispatches CRLF-safe password-setup emails without leaking secrets.
type PasswordSetupMailer interface {
	SendPasswordSetup(ctx context.Context, msg PasswordSetupEmail) error
}

// ValidateEmailAddress strictly validates a bare email address and rejects CR, LF, NUL,
// whitespace, display names, and header-injection metacharacters fail-closed.
func ValidateEmailAddress(addr string) error {
	if addr == "" || len(addr) < 3 || len(addr) > 254 {
		return fmt.Errorf("%w: email address length out of bounds", api.ErrInvalidInput)
	}
	if !utf8.ValidString(addr) {
		return fmt.Errorf("%w: email address must be valid UTF-8", api.ErrInvalidInput)
	}
	if strings.ContainsAny(addr, "\r\n\x00") || hasControlChars(addr) {
		return fmt.Errorf("%w: %w: email address contains forbidden CR/LF/NUL/control characters", ErrEmailHeaderInjection, api.ErrInvalidInput)
	}
	if strings.TrimSpace(addr) != addr || strings.ContainsAny(addr, " \t<>\"'\\;,") {
		return fmt.Errorf("%w: email must be a bare address without display name or whitespace", api.ErrInvalidInput)
	}
	parsed, err := mail.ParseAddress(addr)
	if err != nil || parsed.Name != "" || parsed.Address != addr {
		return fmt.Errorf("%w: invalid email address", api.ErrInvalidInput)
	}
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at >= len(addr)-1 {
		return fmt.Errorf("%w: email must contain local and domain parts", api.ErrInvalidInput)
	}
	domain := addr[at+1:]
	if !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return fmt.Errorf("%w: email domain must be a valid hostname", api.ErrInvalidInput)
	}
	return nil
}

// ValidateEmailHeaderValue rejects CR, LF, NUL, and control characters in any email header value.
func ValidateEmailHeaderValue(field, val string) error {
	if !utf8.ValidString(val) {
		return fmt.Errorf("%w: header %q must be valid UTF-8", api.ErrInvalidInput, field)
	}
	if strings.ContainsAny(val, "\r\n\x00") || hasControlChars(val) {
		return fmt.Errorf("%w: %w: header %q contains forbidden CR/LF/NUL/control characters", ErrEmailHeaderInjection, api.ErrInvalidInput, field)
	}
	if utf8.RuneCountInString(val) > maxHeaderValueRunes {
		return fmt.Errorf("%w: header %q exceeds maximum length", api.ErrInvalidInput, field)
	}
	return nil
}

func validateExtraEmailHeaders(extra map[string]string) ([]string, error) {
	keys := make([]string, 0, len(extra))
	for k, v := range extra {
		if strings.ContainsAny(k, "\r\n\x00:") || hasControlChars(k) || !reHeaderName.MatchString(k) {
			return nil, fmt.Errorf("%w: %w: invalid extra header name", ErrEmailHeaderInjection, api.ErrInvalidInput)
		}
		if _, reserved := reservedEmailHeaders[strings.ToLower(k)]; reserved {
			return nil, fmt.Errorf("%w: extra header %q cannot override reserved header", api.ErrInvalidInput, k)
		}
		if err := ValidateEmailHeaderValue(k, v); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, nil
}

func validatePasswordSetupFields(msg PasswordSetupEmail, requireFrom bool) (subject, cleanAuthOrigin, cleanPublicOrigin string, extraKeys []string, err error) {
	if requireFrom || msg.From != "" {
		if err := ValidateEmailAddress(msg.From); err != nil {
			return "", "", "", nil, fmt.Errorf("invalid From address: %w", err)
		}
	}
	if err := ValidateEmailAddress(msg.To); err != nil {
		return "", "", "", nil, fmt.Errorf("invalid To address: %w", err)
	}

	subject = msg.Subject
	if subject == "" {
		subject = DefaultPasswordSetupSubject
	}
	if err := ValidateEmailHeaderValue("Subject", subject); err != nil {
		return "", "", "", nil, err
	}
	if strings.TrimSpace(subject) == "" || utf8.RuneCountInString(subject) > maxEmailSubjectRunes {
		return "", "", "", nil, fmt.Errorf("%w: Subject must be 1..%d printable characters", api.ErrInvalidInput, maxEmailSubjectRunes)
	}

	if err := ValidateEmailHeaderValue("Username", msg.Username); err != nil {
		return "", "", "", nil, err
	}
	if !reAdminUsername.MatchString(msg.Username) {
		return "", "", "", nil, fmt.Errorf("%w: Username must match ^[a-z0-9][a-z0-9-]{1,31}$", api.ErrInvalidInput)
	}

	authOrigin := msg.AuthOrigin
	if authOrigin == "" {
		authOrigin = DefaultAuthOrigin
	}
	if err := ValidateEmailHeaderValue("AuthOrigin", authOrigin); err != nil {
		return "", "", "", nil, err
	}
	cleanAuthOrigin, err = validateHTTPSOrigin(authOrigin)
	if err != nil {
		return "", "", "", nil, fmt.Errorf("%w: AuthOrigin: %v", api.ErrInvalidInput, err)
	}

	publicOrigin := msg.PublicOrigin
	if publicOrigin == "" {
		publicOrigin = DefaultPublicOrigin
	}
	if err := ValidateEmailHeaderValue("PublicOrigin", publicOrigin); err != nil {
		return "", "", "", nil, err
	}
	cleanPublicOrigin, err = validateHTTPSOrigin(publicOrigin)
	if err != nil {
		return "", "", "", nil, fmt.Errorf("%w: PublicOrigin: %v", api.ErrInvalidInput, err)
	}

	extraKeys, err = validateExtraEmailHeaders(msg.ExtraHeaders)
	if err != nil {
		return "", "", "", nil, err
	}
	return subject, cleanAuthOrigin, cleanPublicOrigin, extraKeys, nil
}

// BuildPasswordSetupMessage validates every envelope and header field against CRLF/NUL
// header injection and renders an RFC 5322 CRLF-delimited plain-text setup email.
func BuildPasswordSetupMessage(msg PasswordSetupEmail) ([]byte, error) {
	subject, cleanAuthOrigin, cleanPublicOrigin, extraKeys, err := validatePasswordSetupFields(msg, true)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	writeHeader := func(name, value string) {
		buf.WriteString(name)
		buf.WriteString(": ")
		buf.WriteString(value)
		buf.WriteString("\r\n")
	}

	writeHeader("From", msg.From)
	writeHeader("To", msg.To)
	writeHeader("Subject", subject)
	writeHeader("MIME-Version", "1.0")
	writeHeader("Content-Type", "text/plain; charset=UTF-8")
	writeHeader("Auto-Submitted", "auto-generated")
	for _, k := range extraKeys {
		writeHeader(k, msg.ExtraHeaders[k])
	}
	buf.WriteString("\r\n")

	// RFC 5322 CRLF-delimited plain-text body containing zero secrets.
	fmt.Fprintf(&buf, "Hello %s,\r\n\r\n", msg.Username)
	fmt.Fprintf(&buf, "Your Anvil Bench account has been provisioned.\r\n")
	fmt.Fprintf(&buf, "Complete password and passkey setup at: %s/reset-password/step1\r\n", cleanAuthOrigin)
	fmt.Fprintf(&buf, "Then open your workspace at: %s/\r\n", cleanPublicOrigin)
	return buf.Bytes(), nil
}

// SMTPSendFunc abstracts the underlying SMTP transport for deterministic offline testing.
type SMTPSendFunc func(ctx context.Context, addr string, auth smtp.Auth, from string, to []string, raw []byte) error

// SMTPPasswordSetupMailerConfig configures the CRLF-safe SMTP password-setup mailer.
type SMTPPasswordSetupMailerConfig struct {
	Addr         string
	From         string
	Subject      string
	AuthOrigin   string
	PublicOrigin string
	Username     string
	PasswordFile string
	ExtraHeaders map[string]string
	TLSConfig    *tls.Config
	ImplicitTLS  bool
	Timeout      time.Duration
	SendFunc     SMTPSendFunc
}

// SMTPPasswordSetupMailer sends RFC 5322 CRLF-safe password-setup emails over SMTP.
type SMTPPasswordSetupMailer struct {
	addr         string
	host         string
	from         string
	subject      string
	authOrigin   string
	publicOrigin string
	username     string
	passwordFile string
	extraHeaders map[string]string
	tlsConfig    *tls.Config
	implicitTLS  bool
	timeout      time.Duration
	sendFn       SMTPSendFunc
}

var _ PasswordSetupMailer = (*SMTPPasswordSetupMailer)(nil)

// NewSMTPPasswordSetupMailer validates static mailer configuration fail-closed.
func NewSMTPPasswordSetupMailer(cfg SMTPPasswordSetupMailerConfig) (*SMTPPasswordSetupMailer, error) {
	addr := strings.TrimSpace(cfg.Addr)
	if addr == "" || hasControlChars(addr) {
		return nil, fmt.Errorf("%w: SMTP Addr is required", api.ErrInvalidConfig)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("%w: SMTP Addr %q must be host:port", api.ErrInvalidConfig, cfg.Addr)
	}
	if err := ValidateEmailAddress(cfg.From); err != nil {
		return nil, fmt.Errorf("%w: mailer From: %v", api.ErrInvalidConfig, err)
	}
	subject := cfg.Subject
	if subject == "" {
		subject = DefaultPasswordSetupSubject
	}
	if err := ValidateEmailHeaderValue("Subject", subject); err != nil {
		return nil, fmt.Errorf("%w: mailer Subject: %v", api.ErrInvalidConfig, err)
	}
	authOrigin := cfg.AuthOrigin
	if authOrigin == "" {
		authOrigin = DefaultAuthOrigin
	}
	authOrigin, err = validateHTTPSOrigin(authOrigin)
	if err != nil {
		return nil, fmt.Errorf("%w: mailer AuthOrigin: %v", api.ErrInvalidConfig, err)
	}
	publicOrigin := cfg.PublicOrigin
	if publicOrigin == "" {
		publicOrigin = DefaultPublicOrigin
	}
	publicOrigin, err = validateHTTPSOrigin(publicOrigin)
	if err != nil {
		return nil, fmt.Errorf("%w: mailer PublicOrigin: %v", api.ErrInvalidConfig, err)
	}

	extraKeys, err := validateExtraEmailHeaders(cfg.ExtraHeaders)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", api.ErrInvalidConfig, err)
	}
	extra := make(map[string]string, len(extraKeys))
	for _, k := range extraKeys {
		extra[k] = cfg.ExtraHeaders[k]
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultSMTPTimeout
	}

	var tlsCfg *tls.Config
	if cfg.TLSConfig != nil {
		tlsCfg = cfg.TLSConfig.Clone()
	}

	return &SMTPPasswordSetupMailer{
		addr:         addr,
		host:         host,
		from:         cfg.From,
		subject:      subject,
		authOrigin:   authOrigin,
		publicOrigin: publicOrigin,
		username:     strings.TrimSpace(cfg.Username),
		passwordFile: strings.TrimSpace(cfg.PasswordFile),
		extraHeaders: extra,
		tlsConfig:    tlsCfg,
		implicitTLS:  cfg.ImplicitTLS || port == "465",
		timeout:      timeout,
		sendFn:       cfg.SendFunc,
	}, nil
}

// SendPasswordSetup validates every email field against CRLF/NUL injection and
// dispatches the message without ever leaking SMTP credentials in errors.
func (m *SMTPPasswordSetupMailer) SendPasswordSetup(ctx context.Context, msg PasswordSetupEmail) error {
	if m == nil {
		return fmt.Errorf("%w: password setup mailer not initialized", api.ErrBackendUnavailable)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	effective := msg
	if effective.From == "" {
		effective.From = m.from
	}
	if effective.Subject == "" {
		effective.Subject = m.subject
	}
	if effective.AuthOrigin == "" {
		effective.AuthOrigin = m.authOrigin
	}
	if effective.PublicOrigin == "" {
		effective.PublicOrigin = m.publicOrigin
	}
	if len(m.extraHeaders) > 0 {
		merged := make(map[string]string, len(m.extraHeaders)+len(effective.ExtraHeaders))
		for k, v := range m.extraHeaders {
			merged[k] = v
		}
		for k, v := range effective.ExtraHeaders {
			merged[k] = v
		}
		effective.ExtraHeaders = merged
	}

	rawMsg, err := BuildPasswordSetupMessage(effective)
	if err != nil {
		return err
	}

	var auth smtp.Auth
	if m.username != "" || m.passwordFile != "" {
		if m.passwordFile == "" {
			return fmt.Errorf("%w: SMTP password file required when username is set", api.ErrInvalidConfig)
		}
		pwBytes, rErr := readStrictSecretFile(m.passwordFile, maxSecretFileBytes)
		if rErr != nil {
			// Never include secret file content in returned error.
			return fmt.Errorf("%w: unable to read SMTP credential file", api.ErrBackendUnavailable)
		}
		pwTrimmed := strings.TrimRight(string(pwBytes), "\r\n")
		zeroBytes(pwBytes)
		if pwTrimmed == "" || hasControlChars(pwTrimmed) {
			return fmt.Errorf("%w: invalid SMTP credential file content", api.ErrInvalidConfig)
		}
		auth = smtp.PlainAuth("", m.username, pwTrimmed, m.host)
	}

	sendCtx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()

	if m.sendFn != nil {
		if err := m.sendFn(sendCtx, m.addr, auth, effective.From, []string{effective.To}, rawMsg); err != nil {
			return fmt.Errorf("%w: password setup email dispatch failed", api.ErrBackendUnavailable)
		}
		return nil
	}

	if err := sendSMTPWithContext(sendCtx, m.addr, auth, m.tlsConfig, m.implicitTLS, effective.From, []string{effective.To}, rawMsg); err != nil {
		return fmt.Errorf("%w: password setup email dispatch failed", api.ErrBackendUnavailable)
	}
	return nil
}

func buildSMTPTLSConfig(host string, base *tls.Config) *tls.Config {
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	return cfg
}

func isLoopbackSMTPHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsLoopback()
	}
	return false
}

func sendSMTPWithContext(ctx context.Context, addr string, auth smtp.Auth, baseTLS *tls.Config, implicitTLS bool, from string, to []string, msg []byte) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	tlsCfg := buildSMTPTLSConfig(host, baseTLS)
	useImplicitTLS := implicitTLS || port == "465"

	var conn net.Conn
	if useImplicitTLS {
		d := &tls.Dialer{
			NetDialer: &net.Dialer{},
			Config:    tlsCfg,
		}
		conn, err = d.DialContext(ctx, "tcp", addr)
	} else {
		var d net.Dialer
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	c, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer func() { _ = c.Close() }()

	if !useImplicitTLS {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(tlsCfg); err != nil {
				return err
			}
		} else if auth != nil && !isLoopbackSMTPHost(host) {
			return errors.New("SMTP server does not advertise STARTTLS for authenticated delivery")
		}
	}

	if auth != nil {
		ok, _ := c.Extension("AUTH")
		if !ok {
			return errors.New("SMTP server does not advertise AUTH extension")
		}
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	for _, rcpt := range to {
		if err := c.Rcpt(rcpt); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// EdgeStatusFunc optionally supplies live edge/ingress telemetry for GET /api/v1/admin/fleet.
type EdgeStatusFunc func(ctx context.Context) api.FleetEdgeStatus

// AdminServiceConfig configures the concrete admin.sock-backed api.AdminService.
type AdminServiceConfig struct {
	MemberEnrollmentSocket string
	// Client communicates with bench-provisioner over admin.sock.
	// If nil, SocketPath is used to construct a provisioner.UnixAdminClient.
	Client AdminRPCClient

	// SocketPath overrides the admin.sock path when Client is nil.
	SocketPath string

	// Timeout bounds individual admin.sock RPC calls when Client is nil.
	Timeout time.Duration

	// ProtectedOperatorPrincipal optionally names the primary operator principal
	// that cannot be deleted, disabled, or demoted.
	ProtectedOperatorPrincipal string

	// IdentitySync optionally synchronizes users and grants with Authelia + Anvil Connect.
	IdentitySync IdentitySyncer

	// Mailer optionally dispatches CRLF-safe password-setup emails on CreateUser.
	Mailer PasswordSetupMailer

	// MailFrom, MailSubject, AuthOrigin, and PublicOrigin populate password-setup emails.
	MailFrom     string
	MailSubject  string
	AuthOrigin   string
	PublicOrigin string

	// EdgeStatus optionally supplies edge health for GET /api/v1/admin/fleet.
	EdgeStatus EdgeStatusFunc

	// DiskStat optionally queries live disk/inode usage for fleet sandbox rows.
	DiskStat DiskStatFunc

	// PrincipalIDGenerator optionally overrides CSPRNG human:<64-hex> generation for tests.
	PrincipalIDGenerator func() (string, error)
}

// AdminService implements api.AdminService backed strictly by bench-provisioner's
// admin.sock RPC, Authelia/Anvil Connect user/grant sync, and CRLF-safe email dispatch.
type AdminService struct {
	memberEnrollmentSocket     string
	client                     AdminRPCClient
	protectedOperatorPrincipal string
	identitySync               IdentitySyncer
	mailer                     PasswordSetupMailer
	mailFrom                   string
	mailSubject                string
	authOrigin                 string
	publicOrigin               string
	edgeStatus                 EdgeStatusFunc
	diskStat                   DiskStatFunc
	genPrincipal               func() (string, error)
}

var _ api.AdminService = (*AdminService)(nil)

// NewAdminService constructs a validated admin.sock-backed AdminService.
func NewAdminService(cfg AdminServiceConfig) (*AdminService, error) {
	client, err := resolveAdminClient(cfg.Client, cfg.SocketPath, cfg.Timeout)
	if err != nil {
		return nil, err
	}
	if cfg.ProtectedOperatorPrincipal != "" && !db.IsValidPrincipalID(cfg.ProtectedOperatorPrincipal) {
		return nil, fmt.Errorf("%w: ProtectedOperatorPrincipal must match human:<64-lowercase-hex>", api.ErrInvalidConfig)
	}

	authOrigin := strings.TrimSpace(cfg.AuthOrigin)
	if authOrigin == "" {
		authOrigin = DefaultAuthOrigin
	}
	authOrigin, err = validateHTTPSOrigin(authOrigin)
	if err != nil {
		return nil, fmt.Errorf("%w: AuthOrigin: %v", api.ErrInvalidConfig, err)
	}

	publicOrigin := strings.TrimSpace(cfg.PublicOrigin)
	if publicOrigin == "" {
		publicOrigin = DefaultPublicOrigin
	}
	publicOrigin, err = validateHTTPSOrigin(publicOrigin)
	if err != nil {
		return nil, fmt.Errorf("%w: PublicOrigin: %v", api.ErrInvalidConfig, err)
	}

	mailFrom := strings.TrimSpace(cfg.MailFrom)
	if mailFrom != "" {
		if err := ValidateEmailAddress(mailFrom); err != nil {
			return nil, fmt.Errorf("%w: MailFrom: %v", api.ErrInvalidConfig, err)
		}
	}
	mailSubject := cfg.MailSubject
	if mailSubject != "" {
		if err := ValidateEmailHeaderValue("MailSubject", mailSubject); err != nil {
			return nil, fmt.Errorf("%w: MailSubject: %v", api.ErrInvalidConfig, err)
		}
	}

	genPrincipal := cfg.PrincipalIDGenerator
	if genPrincipal == nil {
		genPrincipal = generateOpaquePrincipalID
	}

	if path := cfg.MemberEnrollmentSocket; path != "" && (!filepath.IsAbs(path) || filepath.Clean(path) != path || cfg.ProtectedOperatorPrincipal == "" || cfg.IdentitySync != nil || cfg.Mailer != nil) {
		return nil, fmt.Errorf("%w: member enrollment requires a dedicated absolute socket and protected administrator", api.ErrInvalidConfig)
	}
	return &AdminService{
		memberEnrollmentSocket:     cfg.MemberEnrollmentSocket,
		client:                     client,
		protectedOperatorPrincipal: cfg.ProtectedOperatorPrincipal,
		identitySync:               cfg.IdentitySync,
		mailer:                     cfg.Mailer,
		mailFrom:                   mailFrom,
		mailSubject:                mailSubject,
		authOrigin:                 authOrigin,
		publicOrigin:               publicOrigin,
		edgeStatus:                 cfg.EdgeStatus,
		diskStat:                   cfg.DiskStat,
		genPrincipal:               genPrincipal,
	}, nil
}

func (s *AdminService) requireAdmin(caller api.Caller) error {
	if s == nil || s.client == nil {
		return fmt.Errorf("%w: admin service not initialized", api.ErrBackendUnavailable)
	}
	if caller.Role != "admin" || !db.IsValidPrincipalID(caller.Principal) {
		return fmt.Errorf("%w: administrator role required", api.ErrForbidden)
	}
	return nil
}

func (s *AdminService) isProtectedPrincipal(principal string) bool {
	if s.protectedOperatorPrincipal == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(principal), []byte(s.protectedOperatorPrincipal)) == 1
}

// ListUsers returns all principals and their grants from bench-provisioner.
func (s *AdminService) ListUsers(ctx context.Context, caller api.Caller) (api.AdminUsersResponse, error) {
	if err := s.requireAdmin(caller); err != nil {
		return api.AdminUsersResponse{}, err
	}
	resp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action: "list_users",
		Actor:  caller.Principal,
	})
	if err != nil {
		return api.AdminUsersResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !resp.OK {
		return api.AdminUsersResponse{}, mapAdminRPCError(resp)
	}
	users := make([]api.AdminUser, 0, len(resp.Users))
	for _, u := range resp.Users {
		users = append(users, s.toAPIAdminUser(u))
	}
	return api.AdminUsersResponse{Users: users, ConnectEnrollment: s.memberEnrollmentSocket != ""}, nil
}

// GetUser returns a single user record by immutable principal ID.
func (s *AdminService) GetUser(ctx context.Context, caller api.Caller, principal string) (api.AdminUser, error) {
	if err := s.requireAdmin(caller); err != nil {
		return api.AdminUser{}, err
	}
	if !db.IsValidPrincipalID(principal) {
		return api.AdminUser{}, fmt.Errorf("%w: invalid principal", api.ErrInvalidInput)
	}
	resp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:      "get_user",
		Actor:       caller.Principal,
		PrincipalID: principal,
	})
	if err != nil {
		return api.AdminUser{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !resp.OK {
		return api.AdminUser{}, mapAdminRPCError(resp)
	}
	if resp.User == nil {
		return api.AdminUser{}, fmt.Errorf("%w: user not found", api.ErrNotFound)
	}
	return s.toAPIAdminUser(*resp.User), nil
}

// CreateUser validates inputs (including CRLF-safe email checks), allocates an opaque
// human:<64-hex> principal, syncs Authelia/Anvil Connect, persists via admin.sock,
// and optionally dispatches a CRLF-safe password-setup email.
func (s *AdminService) CreateUser(ctx context.Context, caller api.Caller, req api.CreateUserRequest) (api.AdminUser, error) {
	if err := s.requireAdmin(caller); err != nil {
		return api.AdminUser{}, err
	}
	if !reAdminUsername.MatchString(req.Username) {
		return api.AdminUser{}, fmt.Errorf("%w: username must match ^[a-z0-9][a-z0-9-]{1,31}$", api.ErrInvalidInput)
	}
	if err := ValidateEmailAddress(req.Email); err != nil {
		return api.AdminUser{}, err
	}
	if req.Role != "member" && req.Role != "admin" {
		return api.AdminUser{}, fmt.Errorf("%w: role must be member or admin", api.ErrInvalidInput)
	}
	if len(req.Grants) == 0 {
		return api.AdminUser{}, fmt.Errorf("%w: grants must contain at least 1 service", api.ErrInvalidInput)
	}
	grants, err := validateAdminGrants(req.Grants)
	if err != nil {
		return api.AdminUser{}, err
	}

	if s.memberEnrollmentSocket != "" {
		if req.Username[0] < 'a' || req.Username[0] > 'z' {
			return api.AdminUser{}, api.ErrInvalidInput
		}
		if !s.isProtectedPrincipal(caller.Principal) || req.Role != "member" || len(grants) != 1 || grants[0] != "bench" || !req.SendPasswordSetupEmail {
			return api.AdminUser{}, api.ErrForbidden
		}
		return s.enrollMember(ctx, caller, req)
	}
	var setupMsg PasswordSetupEmail
	if req.SendPasswordSetupEmail {
		// Leave From empty when AdminServiceConfig.MailFrom is unset so
		// SMTPPasswordSetupMailer uses its own configured From address.
		setupMsg = PasswordSetupEmail{
			From:         s.mailFrom,
			To:           req.Email,
			Subject:      s.mailSubject,
			Username:     req.Username,
			AuthOrigin:   s.authOrigin,
			PublicOrigin: s.publicOrigin,
		}
		// Pre-validate every email header/body field fail-closed BEFORE any state mutation.
		if _, _, _, _, err := validatePasswordSetupFields(setupMsg, s.mailFrom != ""); err != nil {
			return api.AdminUser{}, err
		}
	}

	principalID, err := s.genPrincipal()
	if err != nil || !db.IsValidPrincipalID(principalID) {
		return api.AdminUser{}, fmt.Errorf("%w: failed to allocate opaque principal", api.ErrBackendUnavailable)
	}

	syncedIdentity := false
	if s.identitySync != nil {
		if err := s.identitySync.SyncUser(ctx, IdentityUserSync{
			PrincipalID: principalID,
			Username:    req.Username,
			Email:       req.Email,
			Role:        req.Role,
			Grants:      grants,
			Disabled:    false,
		}); err != nil {
			return api.AdminUser{}, fmt.Errorf("%w: identity sync failed", api.ErrBackendUnavailable)
		}
		syncedIdentity = true
	}
	persisted := false
	defer func() {
		if syncedIdentity && !persisted {
			_ = s.identitySync.DeleteUser(context.WithoutCancel(ctx), principalID, req.Username)
		}
	}()

	pwSetup := req.SendPasswordSetupEmail
	disabled := false
	resp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:                 "upsert_user",
		Actor:                  caller.Principal,
		PrincipalID:            principalID,
		Username:               req.Username,
		Email:                  req.Email,
		Role:                   req.Role,
		Grants:                 grants,
		HasGrants:              true,
		Disabled:               &disabled,
		PasswordSetupRequested: &pwSetup,
	})
	if err != nil {
		return api.AdminUser{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !resp.OK {
		return api.AdminUser{}, mapAdminRPCError(resp)
	}
	if resp.User == nil {
		return api.AdminUser{}, fmt.Errorf("%w: provisioner returned empty user record", api.ErrBackendUnavailable)
	}
	persisted = true

	if req.SendPasswordSetupEmail && s.mailer != nil {
		if err := s.mailer.SendPasswordSetup(ctx, setupMsg); err != nil {
			return api.AdminUser{}, err
		}
	}
	return s.toAPIAdminUser(*resp.User), nil
}

// UpdateUser updates a user's role, grants, and/or disabled state over admin.sock
// and synchronizes the resulting state to Authelia + Anvil Connect.
func (s *AdminService) UpdateUser(ctx context.Context, caller api.Caller, principal string, req api.UpdateUserRequest) (api.AdminUser, error) {
	if err := s.requireAdmin(caller); err != nil {
		return api.AdminUser{}, err
	}
	if !db.IsValidPrincipalID(principal) {
		return api.AdminUser{}, fmt.Errorf("%w: invalid principal", api.ErrInvalidInput)
	}

	if s.memberEnrollmentSocket != "" && (!s.isProtectedPrincipal(caller.Principal) || req.Role != nil || req.HasGrant || req.Grants != nil || s.isProtectedPrincipal(principal)) {
		return api.AdminUser{}, api.ErrForbidden
	}
	disablingOrDemoting := (req.Disabled != nil && *req.Disabled) || (req.Role != nil && *req.Role != "admin")
	if principal == caller.Principal && disablingOrDemoting {
		return api.AdminUser{}, fmt.Errorf("%w: administrators cannot disable or demote their own account", api.ErrForbidden)
	}
	if s.isProtectedPrincipal(principal) && disablingOrDemoting {
		return api.AdminUser{}, fmt.Errorf("%w: %w: protected operator principal cannot be disabled or demoted", api.ErrForbidden, api.ErrProtectedPrincipal)
	}

	var role string
	if req.Role != nil {
		if *req.Role != "member" && *req.Role != "admin" {
			return api.AdminUser{}, fmt.Errorf("%w: role must be member or admin", api.ErrInvalidInput)
		}
		role = *req.Role
	}

	var grants []string
	if req.HasGrant {
		var err error
		grants, err = validateAdminGrants(req.Grants)
		if err != nil {
			return api.AdminUser{}, err
		}
	}

	resp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:      "update_user",
		Actor:       caller.Principal,
		PrincipalID: principal,
		Role:        role,
		Grants:      grants,
		HasGrants:   req.HasGrant,
		Disabled:    req.Disabled,
	})
	if err != nil {
		return api.AdminUser{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !resp.OK {
		return api.AdminUser{}, mapAdminRPCError(resp)
	}
	if resp.User == nil {
		return api.AdminUser{}, fmt.Errorf("%w: provisioner returned empty user record", api.ErrBackendUnavailable)
	}

	updated := s.toAPIAdminUser(*resp.User)
	if s.identitySync != nil {
		if err := s.identitySync.SyncUser(ctx, IdentityUserSync{
			PrincipalID: updated.Principal,
			Username:    updated.Username,
			Email:       updated.Email,
			Role:        updated.Role,
			Grants:      cloneStrings(updated.Grants),
			Disabled:    updated.Disabled,
		}); err != nil {
			return api.AdminUser{}, fmt.Errorf("%w: identity sync failed", api.ErrBackendUnavailable)
		}
	}
	return updated, nil
}

// DeleteUser enforces self/protected guards and typed-username confirmation,
// executes non-destructive revocation/deletion over admin.sock (preserving ext4 volumes),
// and propagates deletion to Authelia + Anvil Connect.
func (s *AdminService) DeleteUser(ctx context.Context, caller api.Caller, principal string, confirmUsername string) error {
	if err := s.requireAdmin(caller); err != nil {
		return err
	}
	if s.memberEnrollmentSocket != "" {
		return api.ErrForbidden
	}
	if !db.IsValidPrincipalID(principal) {
		return fmt.Errorf("%w: invalid principal", api.ErrInvalidInput)
	}
	if principal == caller.Principal {
		return fmt.Errorf("%w: administrators cannot delete their own account", api.ErrForbidden)
	}
	if s.isProtectedPrincipal(principal) {
		return fmt.Errorf("%w: %w: protected operator principal cannot be deleted", api.ErrForbidden, api.ErrProtectedPrincipal)
	}

	target, err := s.GetUser(ctx, caller, principal)
	if err != nil {
		return err
	}
	if target.Protected || target.Track == provisioner.TrackOperator {
		return fmt.Errorf("%w: %w: operator account cannot be deleted", api.ErrForbidden, api.ErrProtectedPrincipal)
	}
	if subtle.ConstantTimeCompare([]byte(confirmUsername), []byte(target.Username)) != 1 {
		return fmt.Errorf("%w: confirm_username mismatch", api.ErrConfirmationMismatch)
	}

	resp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:      "delete_user",
		Actor:       caller.Principal,
		PrincipalID: principal,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !resp.OK {
		return mapAdminRPCError(resp)
	}

	if s.identitySync != nil {
		if err := s.identitySync.DeleteUser(ctx, principal, target.Username); err != nil {
			return fmt.Errorf("%w: identity delete sync failed", api.ErrBackendUnavailable)
		}
	}
	return nil
}

// ListApprovals returns router API key model-access approval requests.
func (s *AdminService) ListApprovals(ctx context.Context, caller api.Caller) (api.AdminApprovalsResponse, error) {
	if err := s.requireAdmin(caller); err != nil {
		return api.AdminApprovalsResponse{}, err
	}
	resp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action: "list_approvals",
		Actor:  caller.Principal,
	})
	if err != nil {
		return api.AdminApprovalsResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !resp.OK {
		return api.AdminApprovalsResponse{}, mapAdminRPCError(resp)
	}
	out := make([]api.RouterApprovalRequest, 0, len(resp.Approvals))
	for _, a := range resp.Approvals {
		out = append(out, toAPIApproval(a))
	}
	return api.AdminApprovalsResponse{Approvals: out}, nil
}

// DecideApproval approves or declines a pending router model-access request over admin.sock.
func (s *AdminService) DecideApproval(ctx context.Context, caller api.Caller, approvalID string, req api.ApprovalDecisionRequest) (api.RouterApprovalRequest, error) {
	if err := s.requireAdmin(caller); err != nil {
		return api.RouterApprovalRequest{}, err
	}
	approvalID = strings.TrimSpace(approvalID)
	if approvalID == "" || len(approvalID) > 128 || hasControlChars(approvalID) {
		return api.RouterApprovalRequest{}, fmt.Errorf("%w: invalid approval_id", api.ErrInvalidInput)
	}

	var rpcDecision string
	switch req.Decision {
	case "approve", "approved":
		rpcDecision = "approve"
	case "decline", "deny", "denied":
		rpcDecision = "deny"
	default:
		return api.RouterApprovalRequest{}, fmt.Errorf("%w: decision must be approve or decline", api.ErrInvalidInput)
	}

	resp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:         "decide_approval",
		Actor:          caller.Principal,
		ApprovalID:     approvalID,
		Decision:       rpcDecision,
		ApprovedModels: cloneStrings(req.ApprovedModels),
		Reason:         strings.TrimSpace(req.Reason),
	})
	if err != nil {
		return api.RouterApprovalRequest{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !resp.OK {
		return api.RouterApprovalRequest{}, mapAdminRPCError(resp)
	}
	if resp.Approval == nil {
		return api.RouterApprovalRequest{}, fmt.Errorf("%w: provisioner returned empty approval record", api.ErrBackendUnavailable)
	}
	return toAPIApproval(*resp.Approval), nil
}

// GetFleet aggregates global capacity, edge health, and per-sandbox telemetry over admin.sock.
func (s *AdminService) GetFleet(ctx context.Context, caller api.Caller) (api.FleetResponse, error) {
	if err := s.requireAdmin(caller); err != nil {
		return api.FleetResponse{}, err
	}

	stResp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action: "status",
		Actor:  caller.Principal,
	})
	if err != nil {
		return api.FleetResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !stResp.OK || stResp.Status == nil {
		return api.FleetResponse{}, mapAdminRPCError(stResp)
	}

	benchesResp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action: "list_benches",
		Actor:  caller.Principal,
	})
	if err != nil {
		return api.FleetResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !benchesResp.OK {
		return api.FleetResponse{}, mapAdminRPCError(benchesResp)
	}

	edge := api.FleetEdgeStatus{
		TelemetryUnavailable: s.edgeStatus == nil,
		ProvisionerHealthy:   stResp.Status.Healthy,
	}
	if s.edgeStatus != nil {
		edge = s.edgeStatus(ctx)
		edge.ProvisionerHealthy = stResp.Status.Healthy
	}

	sandboxes := make([]api.FleetSandbox, 0, len(benchesResp.Benches))
	for i := range benchesResp.Benches {
		b := &benchesResp.Benches[i]
		if b.Track == provisioner.TrackOperator {
			continue
		}
		metrics := computeStorageMetrics(b, 0, 0, s.diskStat)
		sandboxes = append(sandboxes, api.FleetSandbox{
			SandboxID:      effectiveSandboxID(b),
			Username:       b.OwnerUsername,
			Role:           b.OwnerRole,
			Phase:          b.Phase,
			Port:           b.Port,
			DiskUsedBytes:  metrics.UsedBytes,
			DiskLimitBytes: metrics.LimitBytes,
			InodesUsed:     metrics.UsedInodes,
			InodesLimit:    metrics.LimitInodes,
			MemoryAttached: b.MemoryAttached,
			ImageCurrent:   b.ImageCurrent,
		})
	}

	return api.FleetResponse{
		Capacity: api.FleetCapacity{
			ActiveGuests:     stResp.Status.ActiveGuests,
			MaxSandboxes:     stResp.Status.MaxSandboxes,
			DataFreeBytes:    stResp.Status.DataFreeBytes,
			DataMinFreeBytes: stResp.Status.DataMinFreeBytes,
		},
		Edge:      edge,
		Sandboxes: sandboxes,
	}, nil
}

// SandboxAction executes a confirmed operator lifecycle action (start, stop,
// revoke, or upgrade) against sandboxID over admin.sock.
func (s *AdminService) SandboxAction(ctx context.Context, caller api.Caller, sandboxID string, req api.SandboxActionRequest) (api.SandboxActionResponse, error) {
	if err := s.requireAdmin(caller); err != nil {
		return api.SandboxActionResponse{}, err
	}
	sandboxID = strings.TrimSpace(sandboxID)
	if !db.IsValidSandboxID(sandboxID) {
		return api.SandboxActionResponse{}, fmt.Errorf("%w: invalid sandbox_id", api.ErrInvalidInput)
	}
	if !req.Confirm {
		return api.SandboxActionResponse{}, fmt.Errorf("%w: confirm must be true", api.ErrInvalidInput)
	}

	switch req.Action {
	case "start":
		resp, err := s.client.Call(ctx, provisioner.AdminRequest{
			Action:    "start_bench",
			Actor:     caller.Principal,
			SandboxID: sandboxID,
		})
		if err != nil {
			return api.SandboxActionResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
		}
		if !resp.OK {
			return api.SandboxActionResponse{}, mapAdminRPCError(resp)
		}
		status := provisioner.PhaseRunning
		if resp.Bench != nil && resp.Bench.Phase != "" {
			status = resp.Bench.Phase
		}
		return api.SandboxActionResponse{
			SandboxID: sandboxID,
			Action:    "start",
			Status:    status,
			Message:   "sandbox started",
		}, nil

	case "stop":
		resp, err := s.client.Call(ctx, provisioner.AdminRequest{
			Action:    "stop_bench",
			Actor:     caller.Principal,
			SandboxID: sandboxID,
			Reason:    "admin sandbox stop",
		})
		if err != nil {
			return api.SandboxActionResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
		}
		if !resp.OK {
			return api.SandboxActionResponse{}, mapAdminRPCError(resp)
		}
		status := provisioner.PhaseRevoked
		if resp.Bench != nil && resp.Bench.Phase != "" {
			status = resp.Bench.Phase
		}
		return api.SandboxActionResponse{
			SandboxID: sandboxID,
			Action:    "stop",
			Status:    status,
			Message:   "sandbox stopped; persistent volume preserved",
		}, nil

	case "upgrade":
		resp, err := s.client.Call(ctx, provisioner.AdminRequest{
			Action:    "upgrade_bench",
			Actor:     caller.Principal,
			SandboxID: sandboxID,
		})
		if err != nil {
			return api.SandboxActionResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
		}
		if !resp.OK {
			return api.SandboxActionResponse{}, mapAdminRPCError(resp)
		}
		status := "upgraded"
		msg := "sandbox upgraded; persistent volume preserved"
		if resp.Upgrade != nil {
			switch {
			case containsString(resp.Upgrade.Upgraded, sandboxID):
				status = "upgraded"
				msg = "sandbox upgraded; persistent volume preserved"
			case containsString(resp.Upgrade.UpToDate, sandboxID):
				status = "up_to_date"
				msg = "sandbox already running desired image"
			case containsString(resp.Upgrade.Skipped, sandboxID):
				status = "skipped"
				msg = "sandbox upgrade skipped"
			}
		}
		return api.SandboxActionResponse{
			SandboxID: sandboxID,
			Action:    "upgrade",
			Status:    status,
			Message:   msg,
		}, nil

	case "revoke":
		benchResp, err := s.client.Call(ctx, provisioner.AdminRequest{
			Action:    "get_bench",
			Actor:     caller.Principal,
			SandboxID: sandboxID,
		})
		if err != nil {
			return api.SandboxActionResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
		}
		if !benchResp.OK || benchResp.Bench == nil {
			return api.SandboxActionResponse{}, mapAdminRPCError(benchResp)
		}
		if benchResp.Bench.Track == provisioner.TrackOperator || s.isProtectedPrincipal(benchResp.Bench.OwnerPrincipal) {
			return api.SandboxActionResponse{}, fmt.Errorf("%w: %w: cannot revoke protected operator bench", api.ErrForbidden, api.ErrProtectedPrincipal)
		}
		revResp, err := s.client.Call(ctx, provisioner.AdminRequest{
			Action:      "revoke_grant",
			Actor:       caller.Principal,
			PrincipalID: benchResp.Bench.OwnerPrincipal,
			Service:     "bench",
			Reason:      "admin sandbox revoke",
		})
		if err != nil {
			return api.SandboxActionResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
		}
		if !revResp.OK {
			return api.SandboxActionResponse{}, mapAdminRPCError(revResp)
		}
		return api.SandboxActionResponse{
			SandboxID: sandboxID,
			Action:    "revoke",
			Status:    provisioner.PhaseRevoked,
			Message:   "bench access revoked; persistent volume preserved",
		}, nil

	default:
		return api.SandboxActionResponse{}, fmt.Errorf("%w: unsupported sandbox action %q", api.ErrInvalidInput, req.Action)
	}
}

func (s *AdminService) toAPIAdminUser(u provisioner.AdminUserRecord) api.AdminUser {
	grants := cloneStrings(u.Grants)
	if grants == nil {
		grants = []string{}
	}
	return api.AdminUser{
		Principal:              u.PrincipalID,
		Username:               u.Username,
		Email:                  u.Email,
		Role:                   u.Role,
		Track:                  u.Track,
		Grants:                 grants,
		Disabled:               u.Disabled,
		Protected:              u.Protected || s.isProtectedPrincipal(u.PrincipalID),
		SandboxID:              u.SandboxID,
		PasswordSetupRequested: u.PasswordSetupRequested,
		CreatedAt:              u.CreatedAt,
	}
}

func toAPIApproval(a provisioner.AdminApprovalRecord) api.RouterApprovalRequest {
	reqModels := cloneStrings(a.RequestedModels)
	if reqModels == nil {
		reqModels = []string{}
	}
	return api.RouterApprovalRequest{
		ApprovalID:      a.ApprovalID,
		Principal:       a.PrincipalID,
		Username:        a.Username,
		RequestedModels: reqModels,
		ApprovedModels:  cloneStrings(a.ApprovedModels),
		Status:          a.Status,
		CreatedAt:       a.RequestedAt,
		DecidedAt:       a.DecidedAt,
		DecidedBy:       a.DecidedBy,
	}
}

func validateAdminGrants(grants []string) ([]string, error) {
	seen := make(map[string]struct{}, len(grants))
	out := make([]string, 0, len(grants))
	for i, raw := range grants {
		if !reAdminGrant.MatchString(raw) {
			return nil, fmt.Errorf("%w: grants[%d] %q is invalid", api.ErrInvalidInput, i, raw)
		}
		if _, dup := seen[raw]; dup {
			return nil, fmt.Errorf("%w: duplicate grant %q", api.ErrInvalidInput, raw)
		}
		seen[raw] = struct{}{}
		out = append(out, raw)
	}
	return out, nil
}

func generateOpaquePrincipalID() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "human:" + hex.EncodeToString(raw[:]), nil
}

// The enrollment service creates and binds the verified principal even if
// the browser closes mid-request. Never fall back to a random local account.
func (s *AdminService) enrollMember(ctx context.Context, caller api.Caller, req api.CreateUserRequest) (api.AdminUser, error) {
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", s.memberEnrollmentSocket)
	unavailable := fmt.Errorf("%w: verify enrollment status in Connect before retrying", api.ErrBackendUnavailable)
	if err != nil {
		return api.AdminUser{}, unavailable
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(90 * time.Second)); err != nil {
		return api.AdminUser{}, unavailable
	}
	if err := json.NewEncoder(conn).Encode(map[string]string{"username": req.Username, "email": req.Email}); err != nil {
		return api.AdminUser{}, unavailable
	}
	var reply struct {
		Principal string `json:"principal"`
		Conflict  bool   `json:"conflict"`
	}
	if err := json.NewDecoder(io.LimitReader(conn, 1024)).Decode(&reply); err != nil {
		return api.AdminUser{}, unavailable
	}
	if reply.Conflict {
		return api.AdminUser{}, api.ErrConflict
	}
	if !db.IsValidPrincipalID(reply.Principal) || s.isProtectedPrincipal(reply.Principal) {
		return api.AdminUser{}, unavailable
	}
	user, err := s.GetUser(ctx, caller, reply.Principal)
	if err != nil || user.Principal != reply.Principal || user.Username != req.Username || user.Email != req.Email || user.Role != "member" || user.Protected || user.Disabled || len(user.Grants) != 1 || user.Grants[0] != "bench" || !user.PasswordSetupRequested {
		return api.AdminUser{}, unavailable
	}
	return user, nil
}
