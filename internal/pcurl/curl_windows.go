//go:build windows

package pcurl

import (
	"os/exec"
	"slices"
	"strings"
)

// attachConfig makes curl read config from stdin.
//
// Windows cannot pass extra descriptors to a child process, so the user's stdin
// is not available to curl here: -d @- sends an empty body. See curl_unix.go.
func attachConfig(cmd *exec.Cmd, config string) (cleanup func(), err error) {
	cmd.Args = slices.Insert(cmd.Args, 1, "--config", "-")
	cmd.Stdin = strings.NewReader(config)
	return func() {}, nil
}
