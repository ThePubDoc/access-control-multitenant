// Package migrations embeds the goose SQL migrations so they ship inside the
// binary and apply at service boot (D-14) without a separate migrate step or a
// mounted migrations directory.
package migrations

import "embed"

// FS holds the numbered goose migration files. It is passed to
// goose.NewProvider in internal/platform/db.RunMigrations.
//
//go:embed *.sql
var FS embed.FS
