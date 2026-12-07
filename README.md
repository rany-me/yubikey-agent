# yubikey-agent

yubikey-agent is a seamless ssh-agent for YubiKeys.

* **Easy to use.** A one-command setup, one environment variable, and it just runs in the background.
* **Indestructible.** Tolerates unplugging, sleep, and suspend. Never needs restarting.
* **Compatible.** Provides a public key that works with all services and servers.
* **Secure.** The key is generated on the YubiKey and can't be extracted. Every session requires the PIN, every login requires a touch. Setup takes care of PUK and management key.

Written in Go (1.27 or later), it's based on [github.com/go-piv/piv-go](https://github.com/go-piv/piv-go) (through a fork at [github.com/rany-me/piv-go](https://github.com/rany-me/piv-go)) and [golang.org/x/crypto/ssh](https://golang.org/x/crypto/ssh).

![](https://user-images.githubusercontent.com/1225294/81489747-63a03b00-9247-11ea-923a-b7434bcf7fd1.png)

## Installation

### macOS

This fork isn't in Homebrew itself, but the repository is a tap. It builds from the latest `main`:

```
brew tap rany-me/yubikey-agent https://github.com/rany-me/yubikey-agent
brew install --HEAD rany-me/yubikey-agent/yubikey-agent
brew services start rany-me/yubikey-agent/yubikey-agent
yubikey-agent -setup # generate a new key on the YubiKey
```

To update, run `brew upgrade --fetch-HEAD rany-me/yubikey-agent/yubikey-agent`. If you have the upstream `yubikey-agent` formula installed, `brew uninstall yubikey-agent` first.

Then add the following line to your `~/.zshrc` and restart the shell.

```
export SSH_AUTH_SOCK="$(brew --prefix)/var/run/yubikey-agent.sock"
```

### Linux

#### Homebrew

The same tap works with Homebrew on Linux, and `brew services` runs the agent as a systemd user service. The PC/SC daemon and a graphical `pinentry` come from your distribution, for example on Debian and Ubuntu:

```
sudo apt install pcscd pinentry-gnome3
sudo systemctl enable --now pcscd.socket

brew tap rany-me/yubikey-agent https://github.com/rany-me/yubikey-agent
brew install --HEAD rany-me/yubikey-agent/yubikey-agent
brew services start rany-me/yubikey-agent/yubikey-agent
yubikey-agent -setup # generate a new key on the YubiKey

export SSH_AUTH_SOCK="$(brew --prefix)/var/run/yubikey-agent.sock"
```

#### Other systemd-based Linux systems

Follow [the manual installation instructions](systemd.md).

#### Distribution packages (upstream)

The packages below install [upstream yubikey-agent](https://github.com/FiloSottile/yubikey-agent), without this fork's changes.

##### Arch

On Arch, use [the `yubikey-agent` package](https://aur.archlinux.org/packages/yubikey-agent/) from the AUR.

```
git clone https://aur.archlinux.org/yubikey-agent.git
cd yubikey-agent && makepkg -si

systemctl daemon-reload --user
sudo systemctl enable --now pcscd.socket
systemctl --user enable --now yubikey-agent

export SSH_AUTH_SOCK="${XDG_RUNTIME_DIR}/yubikey-agent/yubikey-agent.sock"
```

##### NixOS / nixpkgs

On NixOS unstable and 20.09 (unreleased at time of writing), you can
add this to your `/etc/nixos/configuration.nix`:

```
services.yubikey-agent.enable = true;
```

This installs `yubikey-agent` and sets up a systemd unit to start
yubikey-agent for you.

On other systems using nix, you can also install from nixpkgs:

```
nix-env -iA nixpkgs.yubikey-agent
```

This installs the software but does *not* install a systemd unit.  You
will have to set up service management manually (see below).

Packaging contributions are very welcome.

### FreeBSD

Install the [`yubikey-agent` port](https://svnweb.freebsd.org/ports/head/security/yubikey-agent/).

### Windows

Windows support is currently WIP.

### Building from source

Building yubikey-agent requires Go 1.27 or later, for the `crypto/mldsa`
package used by post-quantum hybrid keys. On Linux, also install the
[`piv-go` dependencies](https://github.com/go-piv/piv-go#installation).

```
go build
```

## Advanced topics

### Coexisting with other `ssh-agent`s

It's possible to configure `ssh-agent`s on a per-host basis.

For example to only use `yubikey-agent` when connecting to `example.com`, you'd add the following lines to `~/.ssh/config` instead of setting `SSH_AUTH_SOCK`.

```
Host example.com
    IdentityAgent /usr/local/var/run/yubikey-agent.sock
```

To use `yubikey-agent` for all hosts but one, you'd add the following lines instead. In both cases, you can keep using `ssh-add` to interact with the main `ssh-agent`.

```
Host example.com
    IdentityAgent $SSH_AUTH_SOCK

Host *
    IdentityAgent /usr/local/var/run/yubikey-agent.sock
```

### Coexisting with `gpg-agent` and Yubikey Manager

`yubikey-agent` only holds the YubiKey while it is using it. After an operation, it releases the key once it has been idle for 5 seconds. Until then, `gpg-agent`, Yubikey Manager and other applications can't use the PIV and PGP applets. To avoid asking for the PIN every time it reconnects, the agent keeps the PIN in memory.

You can tune this behavior with these flags:

* `-release-after DURATION` sets how long the key can be idle before it is released. The default is `5s`. `0` keeps the old behavior of holding the key until you tell the agent to release it.
* `-pin-cache DURATION` makes the agent forget the PIN after the given time. The default is `0`, which keeps the PIN until you clear it.

To release the key right away, send the agent a hangup signal (`killall -HUP yubikey-agent`). It keeps the cached PIN, so tools that send it to free the YubiKey don't make you enter the PIN again. To also clear the cached PIN, use `ssh-add`'s "delete all identities" flag:

```
ssh-add -D
```

If an operation fails, the agent forgets the cached PIN. That way, a PIN you changed with another tool won't use up your retries.

### Key algorithm, slot, and policies

Run without any of the options below, `-setup` asks for each one interactively. If more than one YubiKey is connected, it also asks which one to use. The defaults are an ECDSA P-256 key in slot 9a (or the next free slot). You need the PIN once per session, and you have to touch the key for every login. You can change all of these:

```
yubikey-agent -setup -algorithm ed25519 -pin-policy once -touch-policy cached
```

* `-algorithm`: `ed25519` (firmware 5.7+), `ecdsa-p256`, `ecdsa-p384`, `rsa2048`, `rsa3072` or `rsa4096` (the last two need firmware 5.7+). There are also two hybrid post-quantum algorithms: `mldsa44-ed25519` (firmware 5.7+) and `mldsa87-p384`. See [below](#post-quantum-hybrid-keys).
* `-pin-policy`: `never`, `once` (per session, cached by the agent) or `always` (asked for every signature, never cached).
* `-touch-policy`: `never`, `always` or `cached` (a touch counts for 15 seconds).
* `-slot`: `9a`, `9c`, `9d`, `9e` or one of the retired slots `82`–`95`. By default, `9a` if it is empty, otherwise the first empty retired slot. Hybrid keys always default to the first empty retired slot.
* `-name`: a label stored in the certificate and shown in the key comment. It defaults to `SSH key TAG`, where TAG is the first 4 bytes of the SHA-256 of the public key in hex.
* `-force`: overwrite a key that is already in the slot (needs `-slot`).

Setup first asks for the current PIN; on a new YubiKey, press Enter to use the factory default. If the PIN is still the default, it makes you choose a new PIN, which also becomes the PUK. It then uses the management key stored on the YubiKey behind the PIN. If the YubiKey still has the default management key, setup replaces it with a random one and stores that instead. Running `-setup` again therefore adds another key, without a reset. It works the same on YubiKeys set up by age-plugin-yubikey or by `ykman piv access change-management-key --protect`.

`-setup` and `-list` wait up to 15 seconds for a YubiKey to be plugged in. If another program holds the YubiKey, they wait a few seconds for it to be released. The agent offers every key yubikey-agent created, plus anything in slot 9a. Keys made by other tools in other slots are not offered, and neither are keys whose certificate doesn't allow signatures, even in slot 9a, so that no key is used for two protocols. `yubikey-agent -list` prints the public keys of every connected YubiKey. Before each key, a comment line gives its slot, algorithm, policies, creation date, and the tool that made it. If several YubiKeys are connected, the agent offers the keys from all of them, each with its own cached PIN. The agent leaves a YubiKey without keys alone until it is plugged in again, so after setting up a new YubiKey, replug it or send the agent a hangup signal. Pass `-serial N` to use only one; for `-setup` and `-list` it picks which YubiKey to use.

### Post-quantum hybrid keys

YubiKeys can't run post-quantum algorithms yet, so yubikey-agent offers hybrid keys as a stopgap. They use OpenSSH's composite signature algorithms:

* `ssh-mldsa44-ed25519`: ML-DSA-44 with Ed25519 (needs YubiKey firmware 5.7+);
* `ssh-mldsa87-p384`: ML-DSA-87 with ECDSA P-384. OpenSSH only added it in its development branch, and doesn't enable it by default. Add `PubkeyAcceptedAlgorithms +ssh-mldsa87-p384` to `ssh_config` and to the server's `sshd_config`.

Both ends need an OpenSSH that supports the algorithm: check with `ssh -Q key`.

```
yubikey-agent -setup -algorithm mldsa44-ed25519
```

The keys are stored as [C2SP piv-hybrid](https://github.com/C2SP/C2SP/blob/deaefb51e21f85c1ba769f423e1fcaf967602b9e/piv-hybrid.md) keys, the same format age-plugin-yubikey uses:

* The Ed25519 or P-384 private key is generated on the YubiKey and never leaves it. It is used with the slot's PIN and touch policies, as usual.
* The ML-DSA public key is in a critical extension of the slot's certificate. Software that doesn't know the format therefore won't use the traditional key on its own.
* The ML-DSA seed is stored in a [piv-data](https://github.com/C2SP/C2SP/blob/deaefb51e21f85c1ba769f423e1fcaf967602b9e/piv-data.md) object tied to the slot. With PIN policy `once` or `always` it is encrypted with a key that can only be read with the PIN. With `never` it is stored in plaintext.

This means local security is weaker than for the traditional half. Anyone with the YubiKey and its PIN can extract the ML-DSA seed, and touch doesn't protect it. Against a quantum attacker, a hybrid key is only as strong as that seed. Against everyone else, it's at least as strong as the YubiKey-bound key.

Each signature is made in two steps: the YubiKey signs first, then the agent decrypts the seed and adds the ML-DSA half. The agent checks the seed against the certificate, and verifies every signature before returning it. `-list` warns about, and the agent skips, hybrid keys whose seed is missing.

If hybrid key generation is interrupted, a slot can end up with data but no certificate. To reuse that slot, select it with `-slot` and pass `-force`.

### Changing PIN and PUK

Use YubiKey Manager to change the PIN and PUK.

`yubikey-agent -setup` sets the PUK to the same value as the PIN.

```
killall -HUP yubikey-agent
ykman piv access change-pin
ykman piv access change-puk
```

### Unblocking the PIN with the PUK

If the wrong PIN is entered incorrectly three times in a row, YubiKey Manager can be used to unlock it.

`yubikey-agent -setup` sets the PUK to the same value as the PIN.

```
ykman piv access unblock-pin
```

If the PUK is also entered incorrectly three times, the key is permanently irrecoverable. The YubiKey PIV applet can be reset with `yubikey-agent --setup --really-delete-all-piv-keys`.

### Manual setup and technical details

`yubikey-agent` only officially supports YubiKeys set up with `yubikey-agent -setup`.

In practice, any PIV token with an RSA, ECDSA (P-256 or P-384) or Ed25519 key and certificate in the Authentication slot (9a) should work, with any PIN and touch policy. Simply skip the setup step and use `ssh-add -L` to view the public key.

`yubikey-agent -setup` generates a random Management Key and [stores it in PIN-protected metadata](https://pkg.go.dev/github.com/go-piv/piv-go/piv?tab=doc#YubiKey.SetMetadata).

### Alternatives

#### Native FIDO2

Recent versions of OpenSSH [support using FIDO2 tokens directly](https://buttondown.email/cryptography-dispatches/archive/cryptography-dispatches-openssh-82-just-works/). Since those are their own key type, they require server-side support, which has only recently reached Debian and [GitHub](https://www.yubico.com/blog/github-now-supports-ssh-security-keys/).

FIDO2 SSH keys by default don't require a PIN, and require a private key file, acting more like a second factor. `yubikey-agent` keys always require PINs and can be ported to a different machine simply by plugging in the YubiKey. (With recent enough tokens such as a YubiKey 5, a similar setup can be achieved by using the `verify-required` and `resident` options, after setting a FIDO2 PIN with YubiKey Manager: the private key file will still be required, but it can be regenerated from the YubiKey.)

#### `gpg-agent`

`gpg-agent` can act as an `ssh-agent`, and it can use keys stored on the PGP applet of a YubiKey.

This requires a finicky setup process dealing with PGP keys and the `gpg` UX, and seems to lose track of the YubiKey and require restarting all the time. Frankly, I've also had enough of PGP and GnuPG.

#### `ssh-agent` and PKCS#11

`ssh-agent` can load PKCS#11 applets to interact with PIV tokens directly. There are two third-party PKCS#11 providers for YubiKeys (OpenSC and ykcs11) and one that ships with macOS (`man 8 ssh-keychain`).

The UX of this solution is poor: it requires calling `ssh-add` to load the PKCS#11 module and to unlock it with the PIN (as the agent has no way of requesting input from the client during use, a limitation that `yubikey-agent` handles with `pinentry`), and needs manual reloading every time the YubiKey is unplugged or the machine goes to sleep.

The ssh-agent that ships with macOS (which is pretty cool, as it starts on demand and is preconfigured in the environment) also has restrictions on where the `.so` modules can be loaded from. It can see through symlinks, so a Homebrew-installed `/usr/local/lib/libykcs11.dylib` won't work, while a hard copy at `/usr/local/lib/libykcs11.copy.dylib` will.

`/usr/lib/ssh-keychain.dylib` works out of the box, but only with RSA keys. Key generation is undocumented.

#### Secretive and SeKey

[Secretive](https://github.com/maxgoedjen/secretive) and [SeKey](https://github.com/sekey/sekey) are similar projects that use the Secure Enclave to store the private key and Touch ID for authorization. The Secure Enclave has so far a worse security track record compared to YubiKeys.

#### `pivy-agent`

[`pivy-agent`](https://github.com/joyent/pivy#using-pivy-agent) is part of a suite of tools to work with PIV tokens. It's similar to `yubikey-agent`, and inspired its design.

The main difference is that it requires unlocking via `ssh-add -X` rather than using a graphical pinentry, and it caches the PIN in memory rather than relying on the device PIN policy. It's also written in C.

`yubikey-agent` also aims to provide an even smoother setup process.
