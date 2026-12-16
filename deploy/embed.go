// Package deploy holds deployment files embedded into the binary, so the
// installer can write the unit file even when it was downloaded on its own.
package deploy

import _ "embed"

// Unit is the systemd unit file for LinuxLens.
//
//go:embed linuxlens.service
var Unit string
