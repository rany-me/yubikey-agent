// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

//go:build !darwin
// +build !darwin

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/twpayne/go-pinentry-minimal/pinentry"
)

// sessionVars are what a graphical pinentry needs to find the session.
var sessionVars = []string{"DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS"}

// importSessionEnv fills in the session variables missing from the
// environment from the systemd user manager's. A user service often starts
// before the graphical session imports them, and without them pinentry falls
// back to curses, which fails without a terminal ("Inappropriate ioctl for
// device"). It runs before each prompt, as the session may start later.
func importSessionEnv() {
	missing := false
	for _, v := range sessionVars {
		if os.Getenv(v) == "" {
			missing = true
		}
	}
	if !missing {
		return
	}
	out, err := exec.Command("systemctl", "--user", "show-environment").Output()
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(line, "=")
		// Values with special characters are printed $'quoted': skip them.
		if !ok || v == "" || strings.HasPrefix(v, "$'") {
			continue
		}
		for _, sv := range sessionVars {
			if k == sv && os.Getenv(k) == "" {
				os.Setenv(k, v)
			}
		}
	}
}

func getPIN(serial uint32, retries int, problem string) (string, error) {
	importSessionEnv()
	opts := []pinentry.ClientOption{
		pinentry.WithBinaryNameFromGnuPGAgentConf(),
		pinentry.WithGPGTTY(),
		pinentry.WithTitle("yubikey-agent PIN Prompt"),
		pinentry.WithDesc(fmt.Sprintf("YubiKey serial number: %d (%d tries remaining)", serial, retries)),
		pinentry.WithPrompt("Please enter your PIN:"),
		// Enable opt-in external PIN caching (in the OS keychain).
		// https://gist.github.com/mdeguzis/05d1f284f931223624834788da045c65#file-info-pinentry-L324
		pinentry.WithOption(pinentry.OptionAllowExternalPasswordCache),
		pinentry.WithKeyInfo(fmt.Sprintf("--yubikey-id-%d", serial)),
	}
	if problem != "" {
		// pinentry doesn't read its cache when an error is set, so the user
		// is asked even if the cache holds the rejected PIN, and a PIN that
		// is accepted replaces the cached one.
		opts = append(opts, pinentry.WithError(problem))
	}
	client, err := pinentry.NewClient(opts...)
	if err != nil {
		return "", err
	}
	defer client.Close()

	pin, _, err := client.GetPIN()
	return pin, err
}
