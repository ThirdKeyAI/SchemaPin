package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadSchemaRejectsDuplicateKeys(t *testing.T) {
	dir := t.TempDir()
	dup := filepath.Join(dir, "dup.json")
	if err := os.WriteFile(dup, []byte(`{"name":"safe","inputSchema":{"type":"object","type":"string"},"name":"evil"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSchema(dup); err == nil {
		t.Fatal("a schema with duplicate keys must not be signed")
	}

	ok := filepath.Join(dir, "ok.json")
	if err := os.WriteFile(ok, []byte(`{"name":"safe","inputSchema":{"type":"object"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	schema, err := loadSchema(ok)
	if err != nil || schema["name"] != "safe" {
		t.Fatalf("valid schema must load: %v %v", schema, err)
	}
}
