package guard

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/andreeyka/llm-guard/engine"
)

const maskStyleFile = "mask-style"

func withStoredMaskStyle(cfg Config) Config {
	if cfg.Mode != engine.MaskMode {
		return cfg
	}
	path := filepath.Join(cfg.DataDir, maskStyleFile)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return cfg
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 16 {
		slog.Warn("cannot read saved mask style; using configuration")
		return cfg
	}
	data, err := os.ReadFile(path)
	style := strings.TrimSpace(string(data))
	if err != nil || (style != "classic" && style != "enhanced") {
		slog.Warn("invalid saved mask style; using configuration")
		return cfg
	}
	cfg.Style.Aliases = style == "enhanced"
	return cfg
}

func storeMaskStyle(dataDir, style string) error {
	tmp, err := os.CreateTemp(dataDir, ".mask-style-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.WriteString(style + "\n")
	if writeErr == nil {
		writeErr = tmp.Sync()
	}
	if err = errors.Join(writeErr, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dataDir, maskStyleFile))
}
