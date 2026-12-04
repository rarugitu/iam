// Package web embeds the built React UI (PRD §7: one binary that serves the UI).
package web

import "embed"

// Dist holds the Vite build output. dist/.gitkeep is committed so the
// embed pattern matches before the UI is built.
//
//go:embed all:dist
var Dist embed.FS
