package cmd

import (
	"encoding/xml"
	"fmt"
	"github.com/glebenator/cvkeharness/internal/osroot"
	"os"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/glebenator/cvkeharness/config"
)

func newDaemonUnitCmd() *cobra.Command {
	c := &cobra.Command{Use: "unit", Short: "Print a service definition for the current user", Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			systemd, _ := c.Flags().GetBool("systemd")
			defer resetFlags(c.Flags())
			if runtime.GOOS == "windows" || (!systemd && runtime.GOOS != "darwin" && runtime.GOOS != "linux") {
				return fmt.Errorf("service units are unsupported on %s; use cvkeharness daemon run", runtime.GOOS)
			}
			binary, err := os.Executable()
			if err != nil {
				return err
			}
			if safeLine(binary) != binary {
				return usageError("install the binary at a path that can be printed safely")
			}
			if runtime.GOOS == "linux" || systemd {
				_, err = fmt.Fprint(c.OutOrStdout(), systemdUnit(binary))
			} else {
				home, homeErr := osroot.Home()
				if homeErr != nil {
					return homeErr
				}
				if safeLine(home) != home {
					return usageError("the home directory path cannot be printed safely in a plist")
				}
				_, err = fmt.Fprint(c.OutOrStdout(), launchdUnit(binary, home))
				warnLaunchdEnv(c)
			}
			return err
		},
	}
	c.Flags().Bool("systemd", false, "print the Linux systemd unit")
	return c
}

func systemdUnit(binary string) string {
	return fmt.Sprintf(`# Save as ~/.config/systemd/user/cvkeharness-scheduler.service.
# systemctl --user daemon-reload
# systemctl --user enable --now cvkeharness-scheduler.service
[Unit]
Description=CvkeHarness job scheduler

[Service]
WorkingDirectory=%%h
ExecStart=%q daemon run
UMask=0077
StateDirectoryMode=0700
LimitCORE=0
KillMode=control-group
LockPersonality=yes
RestrictSUIDSGID=yes
# Approved Tier B actions need the user's normal filesystem and privilege access.
Restart=on-failure
RestartPreventExitStatus=78
# LoadCredential=provider-key:%%h/.cvkeharness/secrets/provider-key
# Point api_key at file:///run/user/<uid>/credentials/cvkeharness-scheduler.service/provider-key.

[Install]
WantedBy=default.target
`, strings.ReplaceAll(binary, "%", "%%"))
}

func launchdUnit(binary, home string) string {
	escape := func(s string) string {
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!-- Save as ~/Library/LaunchAgents/com.cvkeharness.scheduler.plist.
     launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.cvkeharness.scheduler.plist
     launchctl kickstart gui/$(id -u)/com.cvkeharness.scheduler -->
<plist version="1.0"><dict>
  <key>Label</key><string>com.cvkeharness.scheduler</string>
  <key>ProgramArguments</key><array><string>%s</string><string>daemon</string><string>run</string></array>
  <key>WorkingDirectory</key><string>%s</string>
  <key>RunAtLoad</key><true/>
  <key>Umask</key><integer>63</integer>
  <key>SoftResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>
  <key>HardResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>
</dict></plist>
`, escape(binary), escape(home))
}

// warnLaunchdEnv tells the operator that launchd starts the daemon without
// their shell environment, so env:// secret references resolve to nothing.
func warnLaunchdEnv(c *cobra.Command) {
	cfg, err := config.Load()
	if err != nil {
		return
	}
	var names []string
	for _, name := range cfg.ReferencedEnvVars() {
		names = append(names, safeLine(name))
	}
	if len(names) > 0 {
		fmt.Fprintf(c.ErrOrStderr(), "Warning: launchd does not pass your shell environment to the daemon, so env:// keys (%s) will be unset. Use keychain:// or file:// references in config.yaml for the daemon.\n",
			strings.Join(names, ", "))
	}
}
