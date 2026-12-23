package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/textproto"
	"path"
	"slices"
)

// Entry 代表遠端 FTP 目錄中的單一項目（檔案或資料夾）。
type Entry struct {
	Name  string // 檔名或資料夾名稱
	Path  string // 遠端完整路徑 (例如 /hello/v.txt)
	IsDir bool   // 是否為資料夾
	Size  int64  // 檔案大小 (bytes)
}

// FilterOptions 定義遍歷與過濾資料夾的規則。
type FilterOptions struct {
	IncludeDirs []string // 只下載位於符合這些名稱（支援 * ? 萬用字元）的資料夾底下的檔案；空切片表示全部資料夾皆符合
	ExcludeDirs []string // 排除的資料夾名稱（支援 * ? 萬用字元），遇見時直接略過不進入遍歷
}

// List 列出指定遠端資料夾下的所有項目，並在結束後恢復原本的工作目錄。
func (c *FTPSClient) List(ctx context.Context, dir string) ([]Entry, error) {
	origDir, _ := c.pwd()
	if origDir != "" {
		defer func() {
			_, _, _ = c.cmd(250, "CWD %s", origDir)
		}()
	}
	return c.listDir(ctx, dir)
}

// listDir 切換至指定目錄並讀取內容（優先 MLSD，不支援時自動退回 LIST）。
func (c *FTPSClient) listDir(ctx context.Context, dir string) ([]Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cleanDir := normalizeRemoteDir(dir)

	if _, _, err := c.cmd(250, "CWD %s", cleanDir); err != nil {
		return nil, fmt.Errorf("切換目錄至 %q 失敗: %w", cleanDir, err)
	}

	lines, err := c.readListLines(ctx, "MLSD")
	if err == nil {
		return parseMLSDEntries(cleanDir, lines), nil
	}

	var tpErr *textproto.Error
	if errors.As(err, &tpErr) {
		switch tpErr.Code {
		case 500, 502, 504:
			// 伺服器不支援 MLSD，退回傳統 LIST
			lines, err = c.readListLines(ctx, "LIST")
			if err != nil {
				return nil, fmt.Errorf("LIST 失敗: %w", err)
			}
			return parseLISTEntries(cleanDir, lines), nil
		case 450, 550:
			// 部分伺服器對空資料夾回傳 450/550
			return nil, nil
		}
	}

	return nil, fmt.Errorf("MLSD 失敗: %w", err)
}

// Walk 遞迴遍歷指定遠端資料夾，並在整體遍歷結束後恢復原本的工作目錄。
// 若 fn 對某個資料夾回傳 fs.SkipDir，將略過該資料夾內的所有子項目。
func (c *FTPSClient) Walk(ctx context.Context, root string, fn func(entry Entry) error) error {
	origDir, _ := c.pwd()
	if origDir != "" {
		defer func() {
			_, _, _ = c.cmd(250, "CWD %s", origDir)
		}()
	}
	return c.walkDir(ctx, normalizeRemoteDir(root), fn)
}

func (c *FTPSClient) walkDir(ctx context.Context, dir string, fn func(entry Entry) error) error {
	entries, err := c.listDir(ctx, dir)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := fn(entry); err != nil {
			if entry.IsDir && errors.Is(err, fs.SkipDir) {
				continue
			}
			return err
		}
		if entry.IsDir {
			if err := c.walkDir(ctx, entry.Path, fn); err != nil {
				return err
			}
		}
	}
	return nil
}

// FindFilteredFiles 遞迴遍歷 rootDir，根據資料夾名稱過濾規則回傳所有符合條件的遠端檔案清單。
func (c *FTPSClient) FindFilteredFiles(ctx context.Context, rootDir string, opts FilterOptions) ([]Entry, error) {
	rootDir = normalizeRemoteDir(rootDir)
	var matchedFiles []Entry

	// 記錄目前遞迴過程中，哪些目錄路徑已命中 IncludeDirs 條件
	matchedDirPaths := map[string]bool{}
	if len(opts.IncludeDirs) == 0 {
		matchedDirPaths[rootDir] = true
	} else if rootName := path.Base(rootDir); rootName != "/" && matchAnyPattern(rootName, opts.IncludeDirs) {
		matchedDirPaths[rootDir] = true
	}

	err := c.Walk(ctx, rootDir, func(entry Entry) error {
		parentMatched := matchedDirPaths[path.Dir(entry.Path)]

		if entry.IsDir {
			if matchAnyPattern(entry.Name, opts.ExcludeDirs) {
				return fs.SkipDir
			}
			if parentMatched || matchAnyPattern(entry.Name, opts.IncludeDirs) {
				matchedDirPaths[entry.Path] = true
			}
			return nil
		}

		if parentMatched {
			matchedFiles = append(matchedFiles, entry)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	return matchedFiles, nil
}

// matchAnyPattern 檢查名稱是否符合任一萬用字元規則。
func matchAnyPattern(name string, patterns []string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool {
		matched, err := path.Match(p, name)
		return err == nil && matched
	})
}
