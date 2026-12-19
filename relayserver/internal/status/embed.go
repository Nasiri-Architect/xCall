// internal/status/embed.go
package status

import "embed"

// HTML contains the self-contained Persian RTL monitoring dashboard embedded into the binary.
//
//go:embed status.html
var HTML []byte

// Fonts holds embedded Vazirmatn WOFF2 font subsets so the status page uses Vazirmatn offline without any CDN.
//
//go:embed fonts/*.woff2
var Fonts embed.FS
