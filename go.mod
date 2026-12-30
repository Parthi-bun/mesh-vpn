// The module path is a placeholder until the project has its final name.
module meshvpn

go 1.26.0

// Everything is built with this version. Once a newer one corrects a vulnerability that matters here, the
// scan in CI fails.
toolchain go1.26.12

require golang.org/x/sys v0.51.0

require (
	golang.org/x/crypto v0.62.0
	modernc.org/sqlite v1.64.0
)

require (
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	modernc.org/libc v1.80.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)
