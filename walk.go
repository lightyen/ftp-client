package main

import (
	"context"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"
)

type Entry struct {
	Name string
	Path string
	Size int64
}

type FilterOptions struct {
	IncludeDirs []string
	ExcludeDirs []string
}

func normalizeRemoteDir(dir string) string { return path.Clean("/" + dir) }

func parseCSVPatterns(s string) (out []string) {
	for part := range strings.SplitSeq(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func matchAnyPattern(name string, patterns []string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool {
		ok, err := path.Match(p, name)
		return err == nil && ok
	})
}

func (c *SFTPClient) FindFilteredFiles(ctx context.Context, rootDir string, opts FilterOptions, showProgress bool) ([]Entry, error) {
	rootDir = normalizeRemoteDir(rootDir)
	var (
		files   []Entry
		scanned int
		walk    func(dir string, matched bool) error
	)
	walk = func(dir string, matched bool) error {
		scanned++
		if showProgress {
			fmt.Printf("\r  掃描中 (%d 資料夾, %d 檔案): %.40s\033[K", scanned, len(files), path.Base(dir))
		}
		infos, err := c.readDir(ctx, dir)
		if err != nil {
			return err
		}
		for _, info := range infos {
			name := info.Name()
			if name == "" || strings.HasPrefix(name, ".") {
				continue
			}
			full := path.Join(dir, name)
			if info.IsDir() {
				if !matchAnyPattern(name, opts.ExcludeDirs) {
					if err := walk(full, matched || matchAnyPattern(name, opts.IncludeDirs)); err != nil {
						return err
					}
				}
			} else if matched {
				files = append(files, Entry{Name: name, Path: full, Size: info.Size()})
			}
		}
		return nil
	}

	rootMatched := len(opts.IncludeDirs) == 0 || (rootDir != "/" && matchAnyPattern(path.Base(rootDir), opts.IncludeDirs))
	err := walk(rootDir, rootMatched)
	if showProgress && scanned > 0 {
		fmt.Print("\r\033[K")
	}
	return files, err
}

func loadDirList(filePath string) ([]string, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("讀取資料夾清單檔 %q 失敗: %w", filePath, err)
	}
	var dirs []string
	for line := range strings.Lines(strings.TrimPrefix(string(data), "\uFEFF")) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			dirs = append(dirs, line)
		}
	}
	return dirs, nil
}

func (c *SFTPClient) resolveTargetDirs(ctx context.Context, baseDir string, rawEntries []string) ([]string, []string, error) {
	baseClean := normalizeRemoteDir(baseDir)
	seen := make(map[string]bool, len(rawEntries))
	dirCache := make(map[string][]os.FileInfo)

	var resolved, warnings []string
	addUnique := func(p string) {
		if p = normalizeRemoteDir(p); !seen[p] {
			seen[p] = true
			resolved = append(resolved, p)
		}
	}

	for _, raw := range rawEntries {
		full := normalizeRemoteDir(raw)
		if !strings.HasPrefix(raw, "/") {
			full = normalizeRemoteDir(path.Join(baseClean, raw))
		}
		if !strings.ContainsAny(full, "*?") {
			addUnique(full)
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, warnings, err
		}

		parentDir, pattern := path.Dir(full), strings.ReplaceAll(path.Base(full), "[", "\\[")
		infos, ok := dirCache[parentDir]
		if !ok {
			var err error
			if infos, err = c.readDir(ctx, parentDir); err != nil {
				return nil, warnings, fmt.Errorf("列出目錄 %q 以比對 %q 失敗: %w", parentDir, raw, err)
			}
			dirCache[parentDir] = infos
		}

		matched := false
		for _, info := range infos {
			if info.IsDir() && !strings.HasPrefix(info.Name(), ".") {
				if ok, err := path.Match(pattern, info.Name()); err == nil && ok {
					addUnique(path.Join(parentDir, info.Name()))
					matched = true
				}
			}
		}
		if !matched {
			warnings = append(warnings, fmt.Sprintf("清單項目 %q 在 %s 中找不到符合的資料夾", raw, parentDir))
		}
	}
	return resolved, warnings, nil
}
