//go:build !windows

package pcurl

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
)

// attachConfig makes curl read config from a dedicated pipe (fd 3). Unlike
// --config -, it leaves stdin to the user, so -d @- and -T - keep working.
// The caller must call cleanup after the command finishes.
func attachConfig(cmd *exec.Cmd, config string) (cleanup func(), err error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("create config pipe: %w", err)
	}
	go func() {
		defer w.Close()
		_, _ = io.WriteString(w, config)
	}()

	cmd.Args = slices.Insert(cmd.Args, 1, "--config", "/dev/fd/3")
	cmd.ExtraFiles = []*os.File{r} // ExtraFiles[0] becomes fd 3
	return func() { r.Close() }, nil
}
