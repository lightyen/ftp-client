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
	Name  string
	Path  string
	Size  int64
	IsDir bool
}

type FilterOptions struct {
	IncludeDirs []string
	ExcludeDirs []string
}

func normalizeRemoteDir(dir string) string { return path.Clean("/" + dir) }

func resolveRemotePath(baseDir, target string) string {
	if strings.HasPrefix(target, "/") {
		return normalizeRemoteDir(target)
	}
	return normalizeRemoteDir(path.Join(normalizeRemoteDir(baseDir), target))
}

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

func (c *ADBClient) FindFilteredFiles(ctx context.Context, rootDir string, opts FilterOptions, showProgress bool) ([]Entry, error) {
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
		entries, err := c.readDir(ctx, dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if e.Name == "" || strings.HasPrefix(e.Name, ".") {
				continue
			}
			if e.IsDir {
				if !matchAnyPattern(e.Name, opts.ExcludeDirs) {
					if err := walk(e.Path, matched || matchAnyPattern(e.Name, opts.IncludeDirs)); err != nil {
						return err
					}
				}
			} else if matched {
				files = append(files, e)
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

func (c *ADBClient) resolveTargetDirs(ctx context.Context, baseDir string, rawEntries []string) ([]string, []string, error) {
	baseClean := normalizeRemoteDir(baseDir)
	seen := make(map[string]bool, len(rawEntries))
	dirCache := make(map[string][]Entry)

	var resolved, warnings []string
	addUnique := func(p string) {
		if p = normalizeRemoteDir(p); !seen[p] {
			seen[p] = true
			resolved = append(resolved, p)
		}
	}

	for _, raw := range rawEntries {
		full := resolveRemotePath(baseClean, raw)
		if !strings.ContainsAny(full, "*?") {
			addUnique(full)
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, warnings, err
		}

		parentDir, pattern := path.Dir(full), strings.ReplaceAll(path.Base(full), "[", "\\[")
		entries, ok := dirCache[parentDir]
		if !ok {
			var err error
			if entries, err = c.readDir(ctx, parentDir); err != nil {
				return nil, warnings, fmt.Errorf("列出目錄 %q 以比對 %q 失敗: %w", parentDir, raw, err)
			}
			dirCache[parentDir] = entries
		}

		matched := false
		for _, e := range entries {
			if e.IsDir && !strings.HasPrefix(e.Name, ".") {
				if ok, err := path.Match(pattern, e.Name); err == nil && ok {
					addUnique(e.Path)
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
