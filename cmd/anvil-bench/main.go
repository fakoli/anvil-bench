package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

const (
	exitOK             = 0
	exitNotImplemented = 1
	exitUsageError     = 2
)

type cliError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
}

func (e *cliError) Error() string {
	return e.Message
}

type jsonErrorResponse struct {
	OK      bool     `json:"ok"`
	Command string   `json:"command,omitempty"`
	Error   cliError `json:"error"`
}

type helpSubcommand struct {
	Name    string `json:"name"`
	Summary string `json:"summary"`
}

type helpFlag struct {
	Name        string `json:"name"`
	Default     string `json:"default,omitempty"`
	Description string `json:"description"`
}

type jsonHelpResponse struct {
	OK          bool             `json:"ok"`
	Command     string           `json:"command"`
	Usage       string           `json:"usage"`
	Description string           `json:"description"`
	Subcommands []helpSubcommand `json:"subcommands,omitempty"`
	Flags       []helpFlag       `json:"flags,omitempty"`
}

type subcommand struct {
	Name        string
	Summary     string
	Usage       string
	Description string
	Flags       func(fs *flag.FlagSet, opts *cmdOptions)
	Validate    func(opts *cmdOptions, positional []string) *cliError
	Run         func(opts *cmdOptions, stdout, stderr io.Writer) int
}

type cmdOptions struct {
	jsonOutput      bool
	configPath      string
	outputDir       string
	outputPath      string
	inputPath       string
	passwordFile    string
	listenAddr      string
	socketPath      string
	edgeMode        string
	identityMode    string
	yes             bool
	dryRun          bool
	force           bool
	strict          bool
	verify          bool
	upgradeExisting bool
}

type boolFlag interface {
	IsBoolFlag() bool
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func allSubcommands() []subcommand {
	return []subcommand{
		{
			Name:        "init",
			Summary:     "Run the interactive setup wizard and render manifest/systemd artifacts",
			Usage:       "anvil-bench init [flags]",
			Description: "Bootstrap an Anvil Bench deployment manifest and four-UID systemd unit set without printing secret values.",
			Flags: func(fs *flag.FlagSet, opts *cmdOptions) {
				fs.StringVar(&opts.configPath, "config", "/etc/anvil-bench/manifest.json", "Path to write the deployment manifest")
				fs.StringVar(&opts.outputDir, "output-dir", "", "Directory for rendered deployment artifacts")
				fs.StringVar(&opts.edgeMode, "edge-mode", "cloudflare", "Edge ingress mode: cloudflare or direct-acme")
				fs.StringVar(&opts.identityMode, "identity-mode", "bundled-connect", "Identity mode: bundled-connect or shared-connect")
				fs.BoolVar(&opts.yes, "yes", false, "Accept defaults non-interactively")
				fs.BoolVar(&opts.dryRun, "dry-run", false, "Validate and render without writing files")
				fs.BoolVar(&opts.force, "force", false, "Allow overwriting an existing manifest")
			},
			Validate: func(opts *cmdOptions, positional []string) *cliError {
				if len(positional) > 0 {
					return &cliError{
						Code:    "unexpected_argument",
						Message: fmt.Sprintf("unexpected positional argument %q", positional[0]),
						Hint:    `run "anvil-bench init --help" for usage`,
					}
				}
				if strings.TrimSpace(opts.configPath) == "" {
					return &cliError{
						Code:    "missing_argument",
						Message: "flag --config must not be empty",
						Hint:    `run "anvil-bench init --help" for usage`,
					}
				}
				switch opts.edgeMode {
				case "cloudflare", "direct-acme":
				default:
					return &cliError{
						Code:    "invalid_flag",
						Message: fmt.Sprintf("invalid --edge-mode %q: must be \"cloudflare\" or \"direct-acme\"", opts.edgeMode),
						Hint:    `run "anvil-bench init --help" for usage`,
					}
				}
				switch opts.identityMode {
				case "bundled-connect", "shared-connect":
				default:
					return &cliError{
						Code:    "invalid_flag",
						Message: fmt.Sprintf("invalid --identity-mode %q: must be \"bundled-connect\" or \"shared-connect\"", opts.identityMode),
						Hint:    `run "anvil-bench init --help" for usage`,
					}
				}
				return nil
			},
			Run: unimplementedHandler("init"),
		},
		{
			Name:        "validate",
			Summary:     "Validate a deployment manifest against Anvil Bench contracts",
			Usage:       "anvil-bench validate [flags] [manifest-path]",
			Description: "Validate an Anvil Bench deployment manifest strictly against contracts/bench-manifest.schema.json.",
			Flags: func(fs *flag.FlagSet, opts *cmdOptions) {
				fs.StringVar(&opts.configPath, "config", "", "Path to the deployment manifest JSON file")
				fs.BoolVar(&opts.strict, "strict", true, "Fail closed on unknown fields and insecure combinations")
			},
			Validate: func(opts *cmdOptions, positional []string) *cliError {
				if len(positional) > 1 {
					return &cliError{
						Code:    "unexpected_argument",
						Message: fmt.Sprintf("unexpected positional argument %q", positional[1]),
						Hint:    `run "anvil-bench validate --help" for usage`,
					}
				}
				cfg := strings.TrimSpace(opts.configPath)
				if cfg != "" && len(positional) == 1 {
					return &cliError{
						Code:    "invalid_arguments",
						Message: "specify either --config or a positional manifest path, not both",
						Hint:    `run "anvil-bench validate --help" for usage`,
					}
				}
				if cfg == "" && len(positional) == 1 {
					cfg = strings.TrimSpace(positional[0])
					opts.configPath = cfg
				}
				if cfg == "" {
					return &cliError{
						Code:    "missing_argument",
						Message: "missing required manifest path: pass --config <path> or a manifest path argument",
						Hint:    `run "anvil-bench validate --help" for usage`,
					}
				}
				return nil
			},
			Run: unimplementedHandler("validate"),
		},
		{
			Name:        "proxy",
			Summary:     "Run the bench-proxy HTTP/WebSocket SSO proxy service",
			Usage:       "anvil-bench proxy --config <path> [flags]",
			Description: "Run the isolated bench-proxy service handling acai1 verification, ari1 signing, and /chord WebSocket revocation.",
			Flags: func(fs *flag.FlagSet, opts *cmdOptions) {
				fs.StringVar(&opts.configPath, "config", "", "Path to the deployment manifest JSON file (required)")
				fs.StringVar(&opts.listenAddr, "listen", "", "Override loopback listen address (e.g. 127.0.0.1:18470)")
			},
			Validate: requireConfigOnly("proxy"),
			Run:      unimplementedHandler("proxy"),
		},
		{
			Name:        "egress",
			Summary:     "Run the bench-egress SSRF-hardened outbound proxy service",
			Usage:       "anvil-bench egress --config <path> [flags]",
			Description: "Run the dedicated-UID bench-egress service enforcing public-unicast DNS SSRF filtering over host-local bridge/UDS.",
			Flags: func(fs *flag.FlagSet, opts *cmdOptions) {
				fs.StringVar(&opts.configPath, "config", "", "Path to the deployment manifest JSON file (required)")
				fs.StringVar(&opts.listenAddr, "listen", "", "Override listen address or Unix socket path")
			},
			Validate: requireConfigOnly("egress"),
			Run:      unimplementedHandler("egress"),
		},
		{
			Name:        "api",
			Summary:     "Run the bench-api control-plane API and embedded web UI service",
			Usage:       "anvil-bench api --config <path> [flags]",
			Description: "Run the unprivileged bench-api service serving /api/v1/*, SSE streams, and embedded web assets on loopback.",
			Flags: func(fs *flag.FlagSet, opts *cmdOptions) {
				fs.StringVar(&opts.configPath, "config", "", "Path to the deployment manifest JSON file (required)")
				fs.StringVar(&opts.listenAddr, "listen", "", "Override loopback listen address (e.g. 127.0.0.1:18468)")
			},
			Validate: requireConfigOnly("api"),
			Run:      unimplementedHandler("api"),
		},
		{
			Name:        "provisioner",
			Summary:     "Run the bench-provisioner lifecycle and volume controller service",
			Usage:       "anvil-bench provisioner --config <path> [flags]",
			Description: "Run the bench-provisioner service managing tenant volumes, Connect grant reconciliation, and runtime privilege drops.",
			Flags: func(fs *flag.FlagSet, opts *cmdOptions) {
				fs.StringVar(&opts.configPath, "config", "", "Path to the deployment manifest JSON file (required)")
				fs.StringVar(&opts.socketPath, "socket", "", "Override Unix control socket path (e.g. /run/anvil-bench/provisioner.sock)")
				fs.BoolVar(&opts.upgradeExisting, "upgrade-existing", false, "Upgrade existing managed runtimes during reconciliation")
			},
			Validate: requireConfigOnly("provisioner"),
			Run:      unimplementedHandler("provisioner"),
		},
		{
			Name:        "backup",
			Summary:     "Create a crash-consistent Anvil Bench state and volume backup",
			Usage:       "anvil-bench backup --config <path> --output <path> [flags]",
			Description: "Create a crash-consistent backup of control-plane state, ownership receipts, and mounted tenant volumes.",
			Flags: func(fs *flag.FlagSet, opts *cmdOptions) {
				fs.StringVar(&opts.configPath, "config", "", "Path to the deployment manifest JSON file (required)")
				fs.StringVar(&opts.outputPath, "output", "", "Destination path for the backup snapshot (required)")
				fs.StringVar(&opts.passwordFile, "password-file", "", "Path to backup repository password file (e.g. systemd LoadCredential %d/backup.key)")
				fs.BoolVar(&opts.verify, "verify", false, "Verify snapshot integrity after creation")
			},
			Validate: func(opts *cmdOptions, positional []string) *cliError {
				if err := requireConfigOnly("backup")(opts, positional); err != nil {
					return err
				}
				if strings.TrimSpace(opts.outputPath) == "" {
					return &cliError{
						Code:    "missing_argument",
						Message: "missing required flag --output <path>",
						Hint:    `run "anvil-bench backup --help" for usage`,
					}
				}
				return nil
			},
			Run: unimplementedHandler("backup"),
		},
		{
			Name:        "restore",
			Summary:     "Restore and verify an Anvil Bench backup snapshot",
			Usage:       "anvil-bench restore --config <path> --input <path> [flags]",
			Description: "Verify or restore an Anvil Bench backup snapshot with ownership and epoch checks.",
			Flags: func(fs *flag.FlagSet, opts *cmdOptions) {
				fs.StringVar(&opts.configPath, "config", "", "Path to the deployment manifest JSON file (required)")
				fs.StringVar(&opts.inputPath, "input", "", "Source path of the backup snapshot (required)")
				fs.BoolVar(&opts.verify, "verify", false, "Verify snapshot integrity without applying changes")
			},
			Validate: func(opts *cmdOptions, positional []string) *cliError {
				if err := requireConfigOnly("restore")(opts, positional); err != nil {
					return err
				}
				if strings.TrimSpace(opts.inputPath) == "" {
					return &cliError{
						Code:    "missing_argument",
						Message: "missing required flag --input <path>",
						Hint:    `run "anvil-bench restore --help" for usage`,
					}
				}
				return nil
			},
			Run: unimplementedHandler("restore"),
		},
	}
}

func requireConfigOnly(name string) func(opts *cmdOptions, positional []string) *cliError {
	return func(opts *cmdOptions, positional []string) *cliError {
		if len(positional) > 0 {
			return &cliError{
				Code:    "unexpected_argument",
				Message: fmt.Sprintf("unexpected positional argument %q", positional[0]),
				Hint:    fmt.Sprintf(`run "anvil-bench %s --help" for usage`, name),
			}
		}
		if strings.TrimSpace(opts.configPath) == "" {
			return &cliError{
				Code:    "missing_argument",
				Message: "missing required flag --config <path>",
				Hint:    fmt.Sprintf(`run "anvil-bench %s --help" for usage`, name),
			}
		}
		return nil
	}
}

func unimplementedHandler(name string) func(opts *cmdOptions, stdout, stderr io.Writer) int {
	return func(opts *cmdOptions, _ io.Writer, stderr io.Writer) int {
		writeError(stderr, opts.jsonOutput, name, &cliError{
			Code:    "not_implemented",
			Message: fmt.Sprintf("subcommand %q is not yet implemented in this scaffold", name),
			Hint:    "this subcommand is wired in the CLI dispatcher and implemented by a downstream task",
		})
		return exitNotImplemented
	}
}

func run(args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}

	commands := allSubcommands()
	byName := make(map[string]subcommand, len(commands))
	for _, cmd := range commands {
		byName[cmd.Name] = cmd
	}

	// Pre-scan for --json so unknown root flags or unknown subcommands still emit JSON errors.
	jsonMode := detectJSONPreference(args)

	// Parse root-level flags before the subcommand.
	var (
		showRootHelp bool
		cmdIndex     = -1
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				cmdIndex = i + 1
			}
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			cmdIndex = i
			break
		}
		switch {
		case arg == "-h" || arg == "--help" || arg == "-help":
			showRootHelp = true
		case arg == "--json" || arg == "-json":
			// Valid flag; effective jsonMode was already resolved by detectJSONPreference.
		case strings.HasPrefix(arg, "--json=") || strings.HasPrefix(arg, "-json="):
			valStr := arg[strings.IndexByte(arg, '=')+1:]
			if _, err := strconv.ParseBool(valStr); err != nil {
				writeError(stderr, jsonMode, "", &cliError{
					Code:    "invalid_flag",
					Message: fmt.Sprintf("invalid boolean value %q for --json", valStr),
					Hint:    `pass --json, --json=true, or --json=false`,
				})
				return exitUsageError
			}
		default:
			writeError(stderr, jsonMode, "", &cliError{
				Code:    "unknown_flag",
				Message: fmt.Sprintf("unknown flag %q", flagTokenName(arg)),
				Hint:    `run "anvil-bench --help" for usage`,
			})
			return exitUsageError
		}
	}

	if showRootHelp {
		writeRootHelp(stdout, jsonMode, commands)
		return exitOK
	}

	if cmdIndex == -1 {
		writeError(stderr, jsonMode, "", &cliError{
			Code:    "missing_command",
			Message: "missing required subcommand",
			Hint:    `run "anvil-bench --help" to list available subcommands`,
		})
		return exitUsageError
	}

	cmdName := args[cmdIndex]
	cmdArgs := args[cmdIndex+1:]

	if cmdName == "help" {
		return runHelpCommand(cmdArgs, jsonMode, commands, byName, stdout, stderr)
	}

	cmd, ok := byName[cmdName]
	if !ok {
		writeError(stderr, jsonMode, cmdName, &cliError{
			Code:    "unknown_command",
			Message: fmt.Sprintf("unknown subcommand %q", cmdName),
			Hint:    `run "anvil-bench --help" to list available subcommands`,
		})
		return exitUsageError
	}

	return dispatchSubcommand(cmd, cmdArgs, jsonMode, stdout, stderr)
}

func runHelpCommand(args []string, jsonMode bool, commands []subcommand, byName map[string]subcommand, stdout, stderr io.Writer) int {
	var targets []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			targets = append(targets, args[i+1:]...)
			break
		}
		switch {
		case arg == "-h" || arg == "--help" || arg == "-help":
			continue
		case arg == "--json" || arg == "-json":
			// Valid flag; effective jsonMode was already resolved by detectJSONPreference.
		case strings.HasPrefix(arg, "--json=") || strings.HasPrefix(arg, "-json="):
			valStr := arg[strings.IndexByte(arg, '=')+1:]
			if _, err := strconv.ParseBool(valStr); err != nil {
				writeError(stderr, jsonMode, "help", &cliError{
					Code:    "invalid_flag",
					Message: fmt.Sprintf("invalid boolean value %q for --json", valStr),
					Hint:    `pass --json, --json=true, or --json=false`,
				})
				return exitUsageError
			}
		case strings.HasPrefix(arg, "-") && arg != "-":
			writeError(stderr, jsonMode, "help", &cliError{
				Code:    "unknown_flag",
				Message: fmt.Sprintf("unknown flag %q", flagTokenName(arg)),
				Hint:    `run "anvil-bench --help" for usage`,
			})
			return exitUsageError
		default:
			targets = append(targets, arg)
		}
	}

	if len(targets) == 0 {
		writeRootHelp(stdout, jsonMode, commands)
		return exitOK
	}
	if len(targets) > 1 {
		writeError(stderr, jsonMode, "help", &cliError{
			Code:    "unexpected_argument",
			Message: fmt.Sprintf("unexpected argument %q", targets[1]),
			Hint:    `run "anvil-bench help [subcommand]"`,
		})
		return exitUsageError
	}
	cmd, ok := byName[targets[0]]
	if !ok {
		writeError(stderr, jsonMode, targets[0], &cliError{
			Code:    "unknown_command",
			Message: fmt.Sprintf("unknown subcommand %q", targets[0]),
			Hint:    `run "anvil-bench --help" to list available subcommands`,
		})
		return exitUsageError
	}
	writeSubcommandHelp(stdout, jsonMode, cmd)
	return exitOK
}

func dispatchSubcommand(cmd subcommand, rawArgs []string, inheritedJSON bool, stdout, stderr io.Writer) int {
	opts := cmdOptions{
		jsonOutput: inheritedJSON,
	}
	fs := newSubcommandFlagSet(cmd, &opts)

	normalized, missingValFlag := normalizeSubcommandArgs(fs, rawArgs)
	parseErr := fs.Parse(normalized)
	if parseErr != nil {
		if errors.Is(parseErr, flag.ErrHelp) {
			writeSubcommandHelp(stdout, opts.jsonOutput, cmd)
			return exitOK
		}
		code := classifyFlagError(parseErr)
		writeError(stderr, opts.jsonOutput, cmd.Name, &cliError{
			Code:    code,
			Message: parseErr.Error(),
			Hint:    fmt.Sprintf(`run "anvil-bench %s --help" for usage`, cmd.Name),
		})
		return exitUsageError
	}
	if missingValFlag != "" {
		writeError(stderr, opts.jsonOutput, cmd.Name, &cliError{
			Code:    "missing_argument",
			Message: fmt.Sprintf("flag needs an argument: -%s", missingValFlag),
			Hint:    fmt.Sprintf(`run "anvil-bench %s --help" for usage`, cmd.Name),
		})
		return exitUsageError
	}

	if cmd.Validate != nil {
		if valErr := cmd.Validate(&opts, fs.Args()); valErr != nil {
			writeError(stderr, opts.jsonOutput, cmd.Name, valErr)
			return exitUsageError
		}
	}

	return cmd.Run(&opts, stdout, stderr)
}

func newSubcommandFlagSet(cmd subcommand, opts *cmdOptions) *flag.FlagSet {
	fs := flag.NewFlagSet(cmd.Name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if cmd.Flags != nil {
		cmd.Flags(fs, opts)
	}
	fs.BoolVar(&opts.jsonOutput, "json", opts.jsonOutput, "Emit machine-readable JSON output")
	return fs
}

// normalizeSubcommandArgs reorders flags before positional arguments so flags like
// --json or --help work both before and after positional arguments, while preserving
// "--" termination and preventing reserved global flags (--json, --help) from being
// silently swallowed as missing values for value-taking flags.
func normalizeSubcommandArgs(fs *flag.FlagSet, args []string) ([]string, string) {
	var (
		flagArgs       []string
		positionals    []string
		afterEnd       []string
		sawEnd         bool
		missingValFlag string
	)

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			sawEnd = true
			afterEnd = append(afterEnd, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positionals = append(positionals, arg)
			continue
		}

		if strings.ContainsRune(arg, '=') || strings.HasPrefix(arg, "---") {
			flagArgs = append(flagArgs, arg)
			continue
		}

		name := strings.TrimPrefix(arg, "--")
		if name == arg {
			name = strings.TrimPrefix(arg, "-")
		}
		if name == "h" || name == "help" {
			flagArgs = append(flagArgs, arg)
			continue
		}

		f := fs.Lookup(name)
		if f == nil {
			flagArgs = append(flagArgs, arg)
			continue
		}
		if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
			flagArgs = append(flagArgs, arg)
			continue
		}

		// Value-taking flag: consume the next argument unless it is missing,
		// "--", or a reserved global flag (--json / --help / -h).
		if i+1 < len(args) && args[i+1] != "--" && !isReservedGlobalFlag(args[i+1]) {
			flagArgs = append(flagArgs, arg, args[i+1])
			i++
			continue
		}

		// Record missing value without letting flag.FlagSet swallow an unrelated
		// subsequent flag as the missing value.
		if missingValFlag == "" {
			missingValFlag = name
		}
	}

	out := make([]string, 0, len(flagArgs)+len(positionals)+len(afterEnd)+1)
	// Place any --json flag first so flag.FlagSet applies it even if a later flag fails.
	var deferred []string
	for _, tok := range flagArgs {
		if _, ok := parseJSONFlagToken(tok); ok {
			out = append(out, tok)
		} else {
			deferred = append(deferred, tok)
		}
	}
	out = append(out, deferred...)
	if sawEnd {
		out = append(out, "--")
		out = append(out, positionals...)
		out = append(out, afterEnd...)
	} else {
		out = append(out, positionals...)
	}
	return out, missingValFlag
}

func detectJSONPreference(args []string) bool {
	jsonMode := false
	for _, arg := range args {
		if arg == "--" {
			break
		}
		if val, ok := parseJSONFlagToken(arg); ok {
			jsonMode = val
		}
	}
	return jsonMode
}

func parseJSONFlagToken(arg string) (bool, bool) {
	switch {
	case arg == "--json" || arg == "-json":
		return true, true
	case strings.HasPrefix(arg, "--json=") || strings.HasPrefix(arg, "-json="):
		val, err := strconv.ParseBool(arg[strings.IndexByte(arg, '=')+1:])
		if err != nil {
			return false, false
		}
		return val, true
	default:
		return false, false
	}
}

func isReservedGlobalFlag(arg string) bool {
	if arg == "-h" || arg == "--help" || arg == "-help" {
		return true
	}
	_, isJSON := parseJSONFlagToken(arg)
	return isJSON
}

func flagTokenName(arg string) string {
	if idx := strings.IndexByte(arg, '='); idx >= 0 {
		return arg[:idx]
	}
	return arg
}

func classifyFlagError(err error) string {
	msg := err.Error()
	switch {
	case strings.HasPrefix(msg, "flag provided but not defined:"):
		return "unknown_flag"
	case strings.HasPrefix(msg, "flag needs an argument:"):
		return "missing_argument"
	default:
		return "invalid_flag"
	}
}

func writeRootHelp(w io.Writer, jsonMode bool, commands []subcommand) {
	globalFlags := []helpFlag{
		{Name: "--json", Default: "false", Description: "Emit machine-readable JSON output"},
		{Name: "-h, --help", Description: "Show help for anvil-bench or a subcommand"},
	}
	if jsonMode {
		subs := make([]helpSubcommand, 0, len(commands))
		for _, c := range commands {
			subs = append(subs, helpSubcommand{Name: c.Name, Summary: c.Summary})
		}
		resp := jsonHelpResponse{
			OK:          true,
			Command:     "anvil-bench",
			Usage:       "anvil-bench [global flags] <subcommand> [flags]",
			Description: "Unified multi-UID control-plane CLI for Anvil Bench.",
			Subcommands: subs,
			Flags:       globalFlags,
		}
		writeJSON(w, resp)
		return
	}

	var b strings.Builder
	b.WriteString("anvil-bench — Unified multi-UID control-plane CLI for Anvil Bench\n\n")
	b.WriteString("Usage:\n")
	b.WriteString("  anvil-bench [global flags] <subcommand> [flags]\n\n")
	b.WriteString("Subcommands:\n")
	for _, c := range commands {
		fmt.Fprintf(&b, "  %-13s %s\n", c.Name, c.Summary)
	}
	b.WriteString("\nGlobal flags:\n")
	for _, f := range globalFlags {
		fmt.Fprintf(&b, "  %-13s %s\n", f.Name, f.Description)
	}
	b.WriteString("\nExamples:\n")
	b.WriteString("  anvil-bench init --yes --dry-run --json\n")
	b.WriteString("  anvil-bench validate --config /etc/anvil-bench/manifest.json --json\n")
	b.WriteString("  anvil-bench api --config /etc/anvil-bench/manifest.json --listen 127.0.0.1:18468\n")
	_, _ = io.WriteString(w, b.String())
}

func writeSubcommandHelp(w io.Writer, jsonMode bool, cmd subcommand) {
	var opts cmdOptions
	fs := newSubcommandFlagSet(cmd, &opts)

	var flags []helpFlag
	fs.VisitAll(func(f *flag.Flag) {
		flags = append(flags, helpFlag{
			Name:        "--" + f.Name,
			Default:     f.DefValue,
			Description: f.Usage,
		})
	})
	flags = append(flags, helpFlag{
		Name:        "-h, --help",
		Description: "Show help for this subcommand",
	})

	if jsonMode {
		resp := jsonHelpResponse{
			OK:          true,
			Command:     cmd.Name,
			Usage:       cmd.Usage,
			Description: cmd.Description,
			Flags:       flags,
		}
		writeJSON(w, resp)
		return
	}

	var b strings.Builder
	fmt.Fprintf(&b, "anvil-bench %s — %s\n\n", cmd.Name, cmd.Summary)
	fmt.Fprintf(&b, "%s\n\n", cmd.Description)
	b.WriteString("Usage:\n")
	fmt.Fprintf(&b, "  %s\n\n", cmd.Usage)
	b.WriteString("Flags:\n")
	for _, f := range flags {
		if f.Default != "" && f.Default != "false" {
			fmt.Fprintf(&b, "  %-20s %s (default %q)\n", f.Name, f.Description, f.Default)
		} else {
			fmt.Fprintf(&b, "  %-20s %s\n", f.Name, f.Description)
		}
	}
	_, _ = io.WriteString(w, b.String())
}

func writeError(w io.Writer, jsonMode bool, command string, err *cliError) {
	if jsonMode {
		writeJSON(w, jsonErrorResponse{
			OK:      false,
			Command: command,
			Error:   *err,
		})
		return
	}

	var b strings.Builder
	if command != "" {
		fmt.Fprintf(&b, "anvil-bench %s: error [%s]: %s\n", command, err.Code, err.Message)
	} else {
		fmt.Fprintf(&b, "anvil-bench: error [%s]: %s\n", err.Code, err.Message)
	}
	if err.Hint != "" {
		fmt.Fprintf(&b, "hint: %s\n", err.Hint)
	}
	_, _ = io.WriteString(w, b.String())
}

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}
