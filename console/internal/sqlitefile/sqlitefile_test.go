package sqlitefile

import (
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrepareRejectsSymlinkWideFileAndWritableDir(t *testing.T) {
	for _, kind := range []string{"symlink", "wide-file", "writable-dir", "symlink-dir", "owner-only-dir", "new"} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "data")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "state.db")
			switch kind {
			case "symlink":
				target := filepath.Join(dir, "target")
				if err := os.WriteFile(target, nil, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			case "wide-file":
				if err := os.WriteFile(path, nil, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			case "writable-dir":
				if err := os.Chmod(dir, 0777); err != nil {
					t.Fatal(err)
				}
			case "owner-only-dir":
				if err := os.Chmod(dir, 0755); err != nil {
					t.Fatal(err)
				}
			case "symlink-dir":
				link := dir + "-link"
				if err := os.Symlink(dir, link); err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(link, "state.db")
			}
			abs, err := Prepare(path, kind == "owner-only-dir")
			if kind != "new" {
				if err == nil {
					t.Fatal("accepted unsafe path")
				}
				if kind == "wide-file" && (!strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "0644") || !strings.Contains(err.Error(), "chmod 600")) {
					t.Fatalf("unhelpful error: %v", err)
				}
				if kind == "owner-only-dir" && !strings.Contains(err.Error(), "require 0700 or narrower") {
					t.Fatalf("ambiguous journal directory error: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Lstat(abs)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0600 {
				t.Fatalf("mode=%o", info.Mode().Perm())
			}
		})
	}
}
func TestDriverPragmas(t *testing.T) {
	path, err := Prepare(filepath.Join(t.TempDir(), "data", "db ?#.sqlite"), false)
	if err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(filepath.Dir(path), "missing.db")
	ro, err := sql.Open(Driver, URI(missing, url.Values{"mode": {"ro"}, "_query_only": {"on"}}))
	if err != nil {
		t.Fatal(err)
	}
	if err = ro.Ping(); err == nil {
		t.Error("read-only pool created a database")
	}
	ro.Close()
	if _, err = os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatalf("missing database was created: %v", err)
	}
	for _, mode := range []string{"rw", "ro"} {
		t.Run(mode, func(t *testing.T) {
			q := url.Values{"mode": {mode}}
			if mode == "ro" {
				q.Set("_query_only", "on")
			}
			db, err := sql.Open(Driver, URI(path, q))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			db.SetMaxIdleConns(0)
			for replacement := 0; replacement < 2; replacement++ {
				conn, err := db.Conn(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				for name, want := range map[string]int{"secure_delete": 1, "synchronous": 2, "temp_store": 2} {
					var got int
					if err := conn.QueryRowContext(t.Context(), "PRAGMA "+name).Scan(&got); err != nil {
						t.Fatal(err)
					}
					if got != want {
						t.Errorf("%s=%d, want %d", name, got, want)
					}
				}
				conn.Close()
			}
		})
	}
}
