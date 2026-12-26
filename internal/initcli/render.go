package initcli

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"github.com/fakoli/anvil-bench/deploy/systemd"
	"github.com/fakoli/anvil-bench/internal/config"
)

// Conventional deployment paths and unit filenames.
const (
	DefaultConfigPath    = "/etc/anvil-bench/manifest.json"
	DefaultSystemdDir    = "/etc/systemd/system"
	DefaultBinaryPath    = "/usr/local/bin/anvil-bench"
	DefaultBackupKeyPath = "/etc/anvil-bench/provisioner/backup.key"

	UnitProxy           = config.SystemdUnitProxy
	UnitEgress          = config.SystemdUnitEgress
	UnitAPI             = config.SystemdUnitAPI
	UnitProvisioner     = config.SystemdUnitProvisioner
	UnitBackup          = config.SystemdUnitBackup
	UnitBackupTimer     = "anvil-bench-backup.timer"
	UnitForwardTemplate = config.SystemdUnitForwardTemplate

	credstoreEncryptedPrefix = "/etc/credstore.encrypted/"

	manifestFileMode uint32 = 0o644
	unitFileMode     uint32 = 0o644
	dirCreateMode    uint32 = 0o755
)

type unitSpec struct {
	name  string
	user  string
	group string
}

var canonicalUnitSpecs = []unitSpec{
	{name: UnitProxy, user: "bench-proxy", group: "bench-proxy"},
	{name: UnitEgress, user: "bench-egress", group: "bench-egress"},
	{name: UnitAPI, user: "bench-api", group: "bench-api"},
	{name: UnitProvisioner, user: "root", group: "root"},
	{name: UnitBackup, user: "root", group: "root"},
	{name: UnitBackupTimer, user: "root", group: "root"},
	{name: UnitForwardTemplate, user: "", group: ""},
}

func allUnitNames() []string {
	names := make([]string, len(canonicalUnitSpecs))
	for i, s := range canonicalUnitSpecs {
		names[i] = s.name
	}
	return names
}

// RenderedUnit describes one rendered systemd service unit for an isolated UID.
type RenderedUnit struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	User    string `json:"user"`
	Group   string `json:"group"`
	Mode    string `json:"mode"`
	Content string `json:"content"`
}

// SecretReference describes a host-managed secret file path and permissions.
// It intentionally never holds literal secret material.
type SecretReference struct {
	Name        string `json:"name"`
	Service     string `json:"service"`
	Path        string `json:"path"`
	Owner       string `json:"owner"`
	Mode        string `json:"mode"`
	Description string `json:"description"`
}

// MarshalManifest validates m both in-memory and via config.ParseManifest,
// returning canonical indented JSON bytes with a trailing newline.
func MarshalManifest(m *config.Manifest) ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, wrapValidationError(err)
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, &Error{
			Code:    "marshal_failed",
			Message: fmt.Sprintf("failed to encode manifest JSON: %v", err),
			cause:   err,
		}
	}
	raw = append(raw, '\n')
	if _, err := config.ParseManifest(raw); err != nil {
		return nil, wrapValidationError(err)
	}
	return raw, nil
}

// RenderSystemdUnits renders all canonical Anvil Bench systemd units (the four
// isolated-UID daemons plus backup.service, backup.timer, and forward@.service)
// directly from the embedded deploy/systemd/ templates using secret-file
// references only.
func RenderSystemdUnits(m *config.Manifest, manifestPath, unitDir, binaryPath string) ([]RenderedUnit, error) {
	if m == nil {
		return nil, &Error{
			Code:    "invalid_input",
			Message: "manifest must not be nil",
			cause:   ErrInvalidInput,
		}
	}
	if err := validateSystemdArgPath("manifest_path", manifestPath); err != nil {
		return nil, err
	}
	if err := validateSystemdArgPath("unit_dir", unitDir); err != nil {
		return nil, err
	}
	if err := validateSystemdArgPath("binary_path", binaryPath); err != nil {
		return nil, err
	}

	backupTarget := DefaultBackupTargetDir
	if t := strings.TrimSpace(m.Backup.TargetDir); t != "" {
		if err := validateSystemdArgPath("backup_target_dir", t); err != nil {
			return nil, err
		}
		backupTarget = t
	}

	backupKeyPath := DefaultBackupKeyPath
	if p := strings.TrimSpace(m.Backup.PasswordFile); p != "" {
		if err := validateSystemdArgPath("backup_password_file", p); err != nil {
			return nil, err
		}
		backupKeyPath = p
	}

	backupSchedule := DefaultBackupSchedule
	if s := strings.TrimSpace(m.Backup.Schedule); s != "" {
		if strings.ContainsAny(s, "\r\n\x00") {
			return nil, &Error{
				Code:    "invalid_input",
				Message: "backup.schedule must not contain control characters",
				cause:   ErrInvalidInput,
			}
		}
		backupSchedule = s
	}

	rendered := make([]RenderedUnit, 0, len(canonicalUnitSpecs))
	for _, spec := range canonicalUnitSpecs {
		raw, err := systemd.Templates.ReadFile(spec.name)
		if err != nil {
			return nil, &Error{
				Code:    "io_error",
				Message: fmt.Sprintf("failed to read embedded systemd template %q: %v", spec.name, err),
				cause:   err,
			}
		}
		content := string(raw)

		if spec.name != UnitForwardTemplate {
			if binaryPath != DefaultBinaryPath {
				content = strings.ReplaceAll(content, DefaultBinaryPath, binaryPath)
			}
			if manifestPath != DefaultConfigPath {
				content = strings.ReplaceAll(content, DefaultConfigPath, manifestPath)
			}
		}

		switch spec.name {
		case UnitBackup:
			if backupTarget != DefaultBackupTargetDir {
				content = strings.ReplaceAll(content, DefaultBackupTargetDir, backupTarget)
			}
			if backupKeyPath != DefaultBackupKeyPath {
				defaultCred := "LoadCredential=backup.key:" + DefaultBackupKeyPath
				replacement := "LoadCredential=backup.key:" + backupKeyPath
				if strings.HasPrefix(backupKeyPath, credstoreEncryptedPrefix) {
					replacement = "LoadCredentialEncrypted=backup.key:" + backupKeyPath
				}
				content = strings.Replace(content, defaultCred, replacement, 1)
			}
		case UnitBackupTimer:
			if backupTarget != DefaultBackupTargetDir {
				content = strings.ReplaceAll(content, DefaultBackupTargetDir, backupTarget)
			}
			if backupSchedule != DefaultBackupSchedule {
				content = strings.Replace(content, "OnCalendar="+DefaultBackupSchedule, "OnCalendar="+backupSchedule, 1)
			}
		}

		rendered = append(rendered, RenderedUnit{
			Name:    spec.name,
			Path:    filepath.Join(unitDir, spec.name),
			User:    spec.user,
			Group:   spec.group,
			Mode:    "0644",
			Content: content,
		})
	}
	return rendered, nil
}

// BuildSecretReferences returns the host secret-file references required by the
// deployment without generating or emitting any literal secret values.
func BuildSecretReferences(m *config.Manifest) []SecretReference {
	refs := []SecretReference{
		{
			Name:        "connect-identity-key",
			Service:     UnitProxy,
			Path:        "/etc/anvil-bench/proxy/connect-identity.key",
			Owner:       "root:bench-proxy",
			Mode:        "0640",
			Description: "Per-resource acai1 HMAC key for bench-proxy",
		},
		{
			Name:        "ari-ed25519-key",
			Service:     UnitProxy,
			Path:        "/etc/anvil-bench/proxy/ed25519.key",
			Owner:       "root:bench-proxy",
			Mode:        "0640",
			Description: "Ed25519 private signing key for ari1 session assertions",
		},
		{
			Name:        "cookie-signing-key",
			Service:     UnitProxy,
			Path:        "/etc/anvil-bench/proxy/cookie.key",
			Owner:       "root:bench-proxy",
			Mode:        "0640",
			Description: "HMAC signing key for __Host-roam-target routing cookies",
		},
		{
			Name:        "bench-api-identity-env",
			Service:     UnitAPI,
			Path:        "/etc/anvil-bench/api/bench-api-identity.env",
			Owner:       "bench-api:bench-api",
			Mode:        "0600",
			Description: "Per-resource acai1 HMAC environment file for bench-api (isolated single-service credentials)",
		},
		{
			Name:        "provisioner-owners-json",
			Service:     UnitProvisioner,
			Path:        "/etc/anvil-bench/provisioner/owners.json",
			Owner:       "root:root",
			Mode:        "0600",
			Description: "Root-owned tenant volume ownership receipt ledger",
		},
		{
			Name:        "provisioner-router-env",
			Service:     UnitProvisioner,
			Path:        "/etc/anvil-bench/provisioner/router.env",
			Owner:       "root:root",
			Mode:        "0600",
			Description: "Root-only upstream model router credentials",
		},
		{
			Name:        "provisioner-memory-env",
			Service:     UnitProvisioner,
			Path:        "/etc/anvil-bench/provisioner/memory.env",
			Owner:       "root:root",
			Mode:        "0600",
			Description: "Root-only upstream memory service credentials",
		},
	}

	backupKeyPath := DefaultBackupKeyPath
	if m != nil && strings.TrimSpace(m.Backup.PasswordFile) != "" {
		backupKeyPath = strings.TrimSpace(m.Backup.PasswordFile)
	}
	backupKeyDesc := "Root-owned systemd LoadCredential=backup.key file for crash-consistent backups (or LoadCredentialEncrypted= under /etc/credstore.encrypted/backup.key)"
	if strings.HasPrefix(backupKeyPath, credstoreEncryptedPrefix) {
		backupKeyDesc = "Encrypted systemd LoadCredentialEncrypted=backup.key reference for crash-consistent backups"
	}
	refs = append(refs, SecretReference{
		Name:        "backup-key",
		Service:     UnitBackup,
		Path:        backupKeyPath,
		Owner:       "root:root",
		Mode:        "0600",
		Description: backupKeyDesc,
	})

	if m != nil && m.Edge.Mode == config.EdgeModeCloudflare && m.Edge.Cloudflare != nil {
		refs = append(refs, SecretReference{
			Name:        "cloudflare-tunnel-token",
			Service:     "cloudflared.service",
			Path:        filepath.Join("/etc/anvil-bench/edge", m.Edge.Cloudflare.TokenCredentialName),
			Owner:       "root:root",
			Mode:        "0600",
			Description: "Root-owned systemd LoadCredential= file for Cloudflare Tunnel token (or LoadCredentialEncrypted= under /etc/credstore.encrypted/)",
		})
	}
	return refs
}

func validateSystemdArgPath(field, p string) error {
	if strings.TrimSpace(p) == "" {
		return &Error{
			Code:    "invalid_path",
			Message: fmt.Sprintf("%s must not be empty", field),
			Path:    p,
			cause:   ErrInvalidInput,
		}
	}
	if !filepath.IsAbs(p) {
		return &Error{
			Code:    "invalid_path",
			Message: fmt.Sprintf("%s must be an absolute path (got %q)", field, p),
			Path:    p,
			cause:   ErrInvalidInput,
		}
	}
	if strings.ContainsAny(p, "\r\n\x00 \t%\"'\\;$`") {
		return &Error{
			Code:    "invalid_path",
			Message: fmt.Sprintf("%s must not contain whitespace, control characters, systemd %% specifiers, or quoting characters", field),
			Path:    p,
			cause:   ErrInvalidInput,
		}
	}
	return nil
}

// checkTargetPathSafe verifies that no existing ancestor or final component of
// targetPath is a symlink. When rejectExisting is true and the final target
// already exists, it fails closed with ErrManifestExists.
func checkTargetPathSafe(targetPath string, rejectExisting bool) error {
	segments, err := resolvePathSegments(targetPath)
	if err != nil {
		return err
	}

	dirFlags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	dirFD, err := openNoEINTR(string(os.PathSeparator), dirFlags, 0)
	if err != nil {
		return &Error{
			Code:    "io_error",
			Message: fmt.Sprintf("failed to open root directory: %v", err),
			Path:    targetPath,
			cause:   err,
		}
	}
	defer func() {
		if dirFD >= 0 {
			_ = syscall.Close(dirFD)
		}
	}()

	curPath := string(os.PathSeparator)
	for _, seg := range segments[:len(segments)-1] {
		curPath = filepath.Join(curPath, seg)
		nextFD, openErr := openatNoEINTR(dirFD, seg, dirFlags, 0)
		if openErr != nil {
			if errors.Is(openErr, syscall.ENOENT) {
				// No further components exist yet; existing prefix is symlink-free.
				return nil
			}
			if isSymlinkOpenatErr(dirFD, seg, openErr) {
				return &Error{
					Code:    "symlink_target",
					Message: fmt.Sprintf("refusing symlinked path component %q", curPath),
					Path:    curPath,
					cause:   ErrSymlinkTarget,
				}
			}
			return &Error{
				Code:    "invalid_path",
				Message: fmt.Sprintf("invalid ancestor component %q: %v", curPath, openErr),
				Path:    curPath,
				cause:   openErr,
			}
		}
		_ = syscall.Close(dirFD)
		dirFD = nextFD
	}

	lastSeg := segments[len(segments)-1]
	curPath = filepath.Join(curPath, lastSeg)
	probeFD, probeErr := openatNoEINTR(dirFD, lastSeg, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if probeErr != nil {
		if errors.Is(probeErr, syscall.ENOENT) {
			return nil
		}
		if errors.Is(probeErr, syscall.ELOOP) {
			return &Error{
				Code:    "symlink_target",
				Message: fmt.Sprintf("refusing symlinked target path %q", curPath),
				Path:    curPath,
				cause:   ErrSymlinkTarget,
			}
		}
		return &Error{
			Code:    "io_error",
			Message: fmt.Sprintf("failed to inspect target path %q: %v", curPath, probeErr),
			Path:    curPath,
			cause:   probeErr,
		}
	}
	var st syscall.Stat_t
	statErr := syscall.Fstat(probeFD, &st)
	_ = syscall.Close(probeFD)
	if statErr != nil {
		return &Error{
			Code:    "io_error",
			Message: fmt.Sprintf("failed to stat target path %q: %v", curPath, statErr),
			Path:    curPath,
			cause:   statErr,
		}
	}
	if (st.Mode & syscall.S_IFMT) == syscall.S_IFDIR {
		return &Error{
			Code:    "invalid_path",
			Message: fmt.Sprintf("target path %q is a directory", curPath),
			Path:    curPath,
			cause:   ErrInvalidInput,
		}
	}
	if rejectExisting {
		return &Error{
			Code:    "manifest_exists",
			Message: fmt.Sprintf("refusing to overwrite existing file %q without --force", curPath),
			Path:    curPath,
			cause:   ErrManifestExists,
		}
	}
	return nil
}

// writeFileAtomicNoSymlink creates missing parent directories without following
// symlinks and writes data atomically inside the verified parent directory FD.
func writeFileAtomicNoSymlink(targetPath string, data []byte, fileMode uint32, force bool) error {
	segments, err := resolvePathSegments(targetPath)
	if err != nil {
		return err
	}

	dirFlags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	dirFD, err := openNoEINTR(string(os.PathSeparator), dirFlags, 0)
	if err != nil {
		return &Error{
			Code:    "io_error",
			Message: fmt.Sprintf("failed to open root directory: %v", err),
			Path:    targetPath,
			cause:   err,
		}
	}
	defer func() {
		if dirFD >= 0 {
			_ = syscall.Close(dirFD)
		}
	}()

	curPath := string(os.PathSeparator)
	for _, seg := range segments[:len(segments)-1] {
		curPath = filepath.Join(curPath, seg)
		created := false
		nextFD, openErr := openatNoEINTR(dirFD, seg, dirFlags, 0)
		if openErr != nil {
			if errors.Is(openErr, syscall.ENOENT) {
				mkErr := syscall.Mkdirat(dirFD, seg, dirCreateMode)
				if mkErr == nil {
					created = true
				} else if !errors.Is(mkErr, syscall.EEXIST) {
					return &Error{
						Code:    "io_error",
						Message: fmt.Sprintf("failed to create directory %q: %v", curPath, mkErr),
						Path:    curPath,
						cause:   mkErr,
					}
				}
				nextFD, openErr = openatNoEINTR(dirFD, seg, dirFlags, 0)
			}
		}
		if openErr != nil {
			if isSymlinkOpenatErr(dirFD, seg, openErr) {
				return &Error{
					Code:    "symlink_target",
					Message: fmt.Sprintf("refusing symlinked path component %q", curPath),
					Path:    curPath,
					cause:   ErrSymlinkTarget,
				}
			}
			return &Error{
				Code:    "io_error",
				Message: fmt.Sprintf("failed to open directory %q: %v", curPath, openErr),
				Path:    curPath,
				cause:   openErr,
			}
		}
		if created {
			if chmodErr := syscall.Fchmod(nextFD, dirCreateMode); chmodErr != nil {
				_ = syscall.Close(nextFD)
				return &Error{
					Code:    "io_error",
					Message: fmt.Sprintf("failed to set permissions on directory %q: %v", curPath, chmodErr),
					Path:    curPath,
					cause:   chmodErr,
				}
			}
		}
		_ = syscall.Close(dirFD)
		dirFD = nextFD
	}

	lastSeg := segments[len(segments)-1]
	curPath = filepath.Join(curPath, lastSeg)

	probeFD, probeErr := openatNoEINTR(dirFD, lastSeg, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if probeErr == nil {
		var st syscall.Stat_t
		statErr := syscall.Fstat(probeFD, &st)
		_ = syscall.Close(probeFD)
		if statErr != nil {
			return &Error{
				Code:    "io_error",
				Message: fmt.Sprintf("failed to stat target path %q: %v", curPath, statErr),
				Path:    curPath,
				cause:   statErr,
			}
		}
		if (st.Mode & syscall.S_IFMT) == syscall.S_IFDIR {
			return &Error{
				Code:    "invalid_path",
				Message: fmt.Sprintf("target path %q is a directory", curPath),
				Path:    curPath,
				cause:   ErrInvalidInput,
			}
		}
		if !force {
			return &Error{
				Code:    "manifest_exists",
				Message: fmt.Sprintf("refusing to overwrite existing file %q without --force", curPath),
				Path:    curPath,
				cause:   ErrManifestExists,
			}
		}
	} else if errors.Is(probeErr, syscall.ELOOP) {
		return &Error{
			Code:    "symlink_target",
			Message: fmt.Sprintf("refusing symlinked target path %q", curPath),
			Path:    curPath,
			cause:   ErrSymlinkTarget,
		}
	} else if !errors.Is(probeErr, syscall.ENOENT) {
		return &Error{
			Code:    "io_error",
			Message: fmt.Sprintf("failed to inspect target path %q: %v", curPath, probeErr),
			Path:    curPath,
			cause:   probeErr,
		}
	}

	tmpName, err := randomTempName(lastSeg)
	if err != nil {
		return &Error{
			Code:    "io_error",
			Message: fmt.Sprintf("failed to allocate temp filename: %v", err),
			Path:    curPath,
			cause:   err,
		}
	}

	tmpFlags := syscall.O_WRONLY | syscall.O_CREAT | syscall.O_EXCL | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	tmpFD, err := openatNoEINTR(dirFD, tmpName, tmpFlags, fileMode)
	if err != nil {
		return &Error{
			Code:    "io_error",
			Message: fmt.Sprintf("failed to create temp file in %q: %v", filepath.Dir(curPath), err),
			Path:    curPath,
			cause:   err,
		}
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = syscall.Unlinkat(dirFD, tmpName)
		}
	}()

	tmpFile := os.NewFile(uintptr(tmpFD), filepath.Join(filepath.Dir(curPath), tmpName))
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return &Error{
			Code:    "io_error",
			Message: fmt.Sprintf("failed to write %q: %v", curPath, err),
			Path:    curPath,
			cause:   err,
		}
	}
	if err := syscall.Fchmod(int(tmpFile.Fd()), fileMode); err != nil {
		_ = tmpFile.Close()
		return &Error{
			Code:    "io_error",
			Message: fmt.Sprintf("failed to set permissions on %q: %v", curPath, err),
			Path:    curPath,
			cause:   err,
		}
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return &Error{
			Code:    "io_error",
			Message: fmt.Sprintf("failed to sync %q: %v", curPath, err),
			Path:    curPath,
			cause:   err,
		}
	}
	if err := tmpFile.Close(); err != nil {
		return &Error{
			Code:    "io_error",
			Message: fmt.Sprintf("failed to close %q: %v", curPath, err),
			Path:    curPath,
			cause:   err,
		}
	}

	if err := commitFileAt(dirFD, tmpName, lastSeg, curPath, force); err != nil {
		return err
	}
	cleanup = false
	if err := syscall.Fsync(dirFD); err != nil {
		return &Error{
			Code:    "io_error",
			Message: fmt.Sprintf("committed %q but failed to sync parent directory: %v", curPath, err),
			Path:    curPath,
			cause:   err,
		}
	}
	return nil
}

func commitFileAt(dirFD int, tmpName, dstName, displayPath string, force bool) error {
	if force {
		if err := syscall.Renameat(dirFD, tmpName, dirFD, dstName); err != nil {
			return &Error{
				Code:    "io_error",
				Message: fmt.Sprintf("failed to commit %q: %v", displayPath, err),
				Path:    displayPath,
				cause:   err,
			}
		}
		return nil
	}

	if err := linkatAndUnlink(dirFD, tmpName, dstName); err != nil {
		if errors.Is(err, syscall.EEXIST) {
			return &Error{
				Code:    "manifest_exists",
				Message: fmt.Sprintf("refusing to overwrite existing file %q without --force", displayPath),
				Path:    displayPath,
				cause:   ErrManifestExists,
			}
		}
		return &Error{
			Code:    "io_error",
			Message: fmt.Sprintf("failed to commit %q: %v", displayPath, err),
			Path:    displayPath,
			cause:   err,
		}
	}
	return nil
}

func linkatAndUnlink(dirFD int, tmpName, dstName string) error {
	oldBytes, err := syscall.BytePtrFromString(tmpName)
	if err != nil {
		return err
	}
	newBytes, err := syscall.BytePtrFromString(dstName)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall6(
		syscall.SYS_LINKAT,
		uintptr(dirFD),
		uintptr(unsafe.Pointer(oldBytes)),
		uintptr(dirFD),
		uintptr(unsafe.Pointer(newBytes)),
		0,
		0,
	)
	runtime.KeepAlive(oldBytes)
	runtime.KeepAlive(newBytes)
	if errno != 0 {
		return errno
	}
	return syscall.Unlinkat(dirFD, tmpName)
}

func resolvePathSegments(path string) ([]string, error) {
	if strings.TrimSpace(path) == "" {
		return nil, &Error{
			Code:    "invalid_path",
			Message: "target path must not be empty",
			cause:   ErrInvalidInput,
		}
	}
	if strings.IndexByte(path, 0) >= 0 {
		return nil, &Error{
			Code:    "invalid_path",
			Message: "target path must not contain NUL bytes",
			Path:    path,
			cause:   ErrInvalidInput,
		}
	}
	if strings.HasSuffix(path, string(os.PathSeparator)) {
		return nil, &Error{
			Code:    "invalid_path",
			Message: fmt.Sprintf("target path %q must not end with a path separator", path),
			Path:    path,
			cause:   ErrInvalidInput,
		}
	}

	for _, rawSeg := range strings.Split(path, string(os.PathSeparator)) {
		if rawSeg == ".." {
			return nil, &Error{
				Code:    "invalid_path",
				Message: fmt.Sprintf("target path %q must not contain parent traversal", path),
				Path:    path,
				cause:   ErrInvalidInput,
			}
		}
	}

	var raw string
	if filepath.IsAbs(path) {
		raw = path
	} else {
		wd, err := os.Getwd()
		if err != nil {
			return nil, &Error{
				Code:    "io_error",
				Message: fmt.Sprintf("failed to resolve working directory: %v", err),
				Path:    path,
				cause:   err,
			}
		}
		raw = filepath.Join(wd, path)
	}

	parts := strings.Split(raw, string(os.PathSeparator))
	segments := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		segments = append(segments, seg)
	}
	if len(segments) == 0 {
		return nil, &Error{
			Code:    "invalid_path",
			Message: fmt.Sprintf("target path %q is not a valid file path", path),
			Path:    path,
			cause:   ErrInvalidInput,
		}
	}
	return segments, nil
}

func isSymlinkOpenatErr(dirFD int, seg string, err error) bool {
	if errors.Is(err, syscall.ELOOP) {
		return true
	}
	if errors.Is(err, syscall.ENOTDIR) {
		probeFD, probeErr := openatNoEINTR(dirFD, seg, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if probeErr == nil {
			_ = syscall.Close(probeFD)
		} else if errors.Is(probeErr, syscall.ELOOP) {
			return true
		}
	}
	return false
}

func openNoEINTR(path string, flags int, mode uint32) (int, error) {
	for {
		fd, err := syscall.Open(path, flags, mode)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return fd, err
	}
}

func openatNoEINTR(dirFD int, name string, flags int, mode uint32) (int, error) {
	for {
		fd, err := syscall.Openat(dirFD, name, flags, mode)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return fd, err
	}
}

func randomTempName(base string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf(".%s.tmp-%s", base, hex.EncodeToString(b[:])), nil
}
