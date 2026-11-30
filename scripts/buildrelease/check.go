package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Check the tree that can be shipped, before either building or publishing.
func checkPublic() error {
	forbidden := regexp.MustCompile(`(?:vless|vmess|trojan)://|-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{30,}|(?:tskey|hskey)-(?:auth|api)-[A-Za-z0-9_-]{20,}`)
	sensitiveExtension := regexp.MustCompile(`\.(?:state|key|pem|log)$`)
	return filepath.WalkDir(".", func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "dist" || d.Name() == "__pycache__" {
				return filepath.SkipDir
			}
			return nil
		}
		n := strings.ToLower(d.Name())
		if strings.Contains(n, ".private.") || strings.Contains(n, "credentials") || strings.Contains(n, ".dpapi") || sensitiveExtension.MatchString(n) || d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("private or unsupported file in public tree: %s", p)
		}
		if filepath.ToSlash(p) == "scripts/buildrelease/check.go" || filepath.ToSlash(p) == "scripts/check_public.py" || strings.HasSuffix(n, ".pyc") || strings.HasSuffix(n, ".ttf") {
			return nil
		}
		b, e := os.ReadFile(p)
		if e != nil {
			return e
		}
		if !bytes.ContainsRune(b, '\x00') && forbidden.Match(b) {
			return fmt.Errorf("possible credential in %s", p)
		}
		return nil
	})
}
