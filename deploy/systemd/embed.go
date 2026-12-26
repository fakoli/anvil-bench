package systemd

import "embed"

// Templates embeds the canonical Anvil Bench systemd service and timer unit
// files so internal/initcli renders from the exact single source of truth
// validated by internal/config.ValidateSystemdUnitMap.
//
//go:embed *.service *.timer
var Templates embed.FS
