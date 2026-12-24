package main

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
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

func downloadBatch(ctx context.Context, client *SFTPClient, outRoot *os.Root, tasks []downloadTask, concurrency int) batchResult {
	var totalBytes int64
	for _, t := range tasks {
		totalBytes += t.remote.Size
	}

	workers := min(max(concurrency, 1), len(tasks))
	fmt.Printf("\n開始平行下載 (workers=%d)...\n", workers)
	pb := newProgressBar(len(tasks), totalBytes)

	var (
		idx      atomic.Int64
		wg       sync.WaitGroup
		mu       sync.Mutex
		failures []downloadFailure
	)

	for range workers {
		wg.Go(func() {
			for {
				i := int(idx.Add(1) - 1)
				if i >= len(tasks) {
					return
				}
				t := tasks[i]
				if _, err := client.DownloadFile(ctx, t.remote.Path, outRoot, t.relPath, pb); err != nil {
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
