package main

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

type downloadTask struct {
	remote  Entry
	relPath string
}

type downloadFailure struct {
	remotePath string
	err        error
}

type batchResult struct {
	downloadedFiles int
	downloadedBytes int64
	failures        []downloadFailure
}

func openOutputRoot(outDir string) (*os.Root, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, fmt.Errorf("建立輸出目錄 %q 失敗: %w", outDir, err)
	}
	return os.OpenRoot(outDir)
}

func isSameLocalFile(root *os.Root, relPath string, size int64) bool {
	info, err := root.Stat(relPath)
	return err == nil && info.Mode().IsRegular() && info.Size() == size
}

func filterPendingTasks(root *os.Root, tasks []downloadTask) (pending []downloadTask, skipped int) {
	total := len(tasks)
	pending = slices.DeleteFunc(tasks, func(t downloadTask) bool {
		return isSameLocalFile(root, t.relPath, t.remote.Size)
	})
	return pending, total - len(pending)
}

func buildDownloadTasks(files []Entry, remoteRoot string) []downloadTask {
	rootClean := normalizeRemoteDir(remoteRoot)
	prefix, baseDir := "/", ""
	if rootClean != "/" {
		prefix, baseDir = rootClean+"/", path.Base(rootClean)
	}

	tasks := make([]downloadTask, len(files))
	for i, f := range files {
		rel := cmp.Or(strings.TrimPrefix(strings.TrimPrefix(f.Path, prefix), "/"), f.Name)
		if baseDir != "" {
			rel = path.Join(baseDir, rel)
		}
		tasks[i] = downloadTask{remote: f, relPath: filepath.FromSlash(rel)}
	}
	return tasks
}

func downloadBatch(ctx context.Context, clients []*SFTPClient, outRoot *os.Root, tasks []downloadTask) batchResult {
	var totalBytes int64
	for _, t := range tasks {
		totalBytes += t.remote.Size
	}

	pb := newProgressBar(len(tasks), totalBytes)

	var (
		idx      atomic.Int64
		wg       sync.WaitGroup
		mu       sync.Mutex
		failures []downloadFailure
	)

	workers := min(len(clients), len(tasks))
	for w := range workers {
		wClient := clients[w]
		wg.Go(func() {
			for {
				i := int(idx.Add(1) - 1)
				if i >= len(tasks) {
					return
				}
				t := tasks[i]
				if _, err := wClient.DownloadFile(ctx, t.remote.Path, outRoot, t.relPath, pb); err != nil {
					mu.Lock()
					failures = append(failures, downloadFailure{t.remote.Path, err})
					mu.Unlock()
					continue
				}
				pb.doneFiles.Add(1)
			}
		})
	}

	wg.Wait()
	pb.Stop()

	return batchResult{
		downloadedFiles: int(pb.doneFiles.Load()),
		downloadedBytes: pb.doneBytes.Load(),
		failures:        failures,
	}
}
