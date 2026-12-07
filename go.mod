module github.com/rany-me/yubikey-agent

go 1.27.0

require (
	github.com/go-piv/piv-go/v2 v2.6.1-rany.1
	github.com/twpayne/go-pinentry-minimal v0.0.0-20220113210447-2a5dc4396c2a
	golang.org/x/crypto v0.60.0
	golang.org/x/term v0.48.0
)

require golang.org/x/sys v0.50.0 // indirect

replace github.com/go-piv/piv-go/v2 => github.com/rany-me/piv-go/v2 v2.6.1-rany.1
