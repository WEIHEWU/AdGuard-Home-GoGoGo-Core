// Package configmigrate provides a way to upgrade the YAML configuration file.
package configmigrate

// LastSchemaVersion is the most recent schema version written to disk.
const LastSchemaVersion uint = 34

// MaxToleratedSchemaVersion is the highest newer schema version that is
// structurally compatible with [LastSchemaVersion] and can be normalized back
// to [LastSchemaVersion] on load without losing configuration fields.
const MaxToleratedSchemaVersion uint = 35
