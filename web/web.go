// Package web embeds the HTML templates and static assets.
package web

import "embed"

// Templates holds the html/template sources.
//
//go:embed templates/*.html
var Templates embed.FS

// Static holds the CSS, JavaScript and icons served under /static/.
//
//go:embed static
var Static embed.FS
