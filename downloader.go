package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type downloadTask struct {
	remote  Entry
	relPath string // 相對於輸出根目錄 (*os.Root) 的路徑
}

type downloadFailure struct {
	remotePath string
	err        error
}

type batchResult struct {
	downloadedFiles int
	downloadedBytes int64
	failures        []downloadFailure
	workerWarnings  []string
}

// openOutputRoot 確保輸出目錄存在並開啟 *os.Root，由作業系統層級防止路徑穿越與 Symlink 逃逸。
func openOutputRoot(outDir string) (*os.Root, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, fmt.Errorf("建立輸出目錄 %q 失敗: %w", outDir, err)
	}
	root, err := os.OpenRoot(outDir)
	if err != nil {
		return nil, fmt.Errorf("開啟輸出根目錄 %q 失敗: %w", outDir, err)
	}
	return root, nil
}

// buildDownloadTasks 將遠端檔案清單轉成相對於輸出根目錄的下載任務。
func buildDownloadTasks(files []Entry, remoteRoot string) []downloadTask {
	rootClean := normalizeRemoteDir(remoteRoot)
	tasks := make([]downloadTask, 0, len(files))

	for _, f := range files {
		rel := strings.TrimPrefix(f.Path, rootClean)
		rel = strings.TrimPrefix(rel, "/")
		if rel == "" {
			rel = f.Name
		}
		tasks = append(tasks, downloadTask{
			remote:  f,
			relPath: filepath.FromSlash(rel),
		})
	}
	return tasks
}

// downloadBatch 使用 Worker Pool 平行下載檔案至 outRoot 並即時更新進度條。
// Worker 0 重用 primaryClient；其餘 Worker 透過 dialClient 建立獨立連線。
func downloadBatch(
	ctx context.Context,
	primaryClient *FTPSClient,
	dialClient func(ctx context.Context) (*FTPSClient, error),
	outRoot *os.Root,
	tasks []downloadTask,
	concurrency int,
) batchResult {
	var totalExpectedBytes int64
	for _, t := range tasks {
		totalExpectedBytes += t.remote.Size
	}

	workers := min(max(concurrency, 1), len(tasks))

	fmt.Printf("\n開始平行下載 (workers=%d)...\n", workers)
	pb := newProgressBar(len(tasks), totalExpectedBytes)

	taskCh := make(chan downloadTask, len(tasks))
	for _, t := range tasks {
		taskCh <- t
	}
	close(taskCh)

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		failures []downloadFailure
		warnings []string
	)

	recordFailure := func(remotePath string, err error) {
		mu.Lock()
		failures = append(failures, downloadFailure{remotePath: remotePath, err: err})
		mu.Unlock()
	}

	recordWarning := func(msg string) {
		mu.Lock()
		warnings = append(warnings, msg)
		mu.Unlock()
	}

	for workerID := range workers {
		wg.Go(func() {
			wClient := primaryClient
			if workerID > 0 {
				var err error
				wClient, err = dialClient(ctx)
				if err != nil {
					// 額外 Worker 連不上 (例如伺服器限制最大連線數) 時僅記警告，由其餘存活 Worker 完成下載
					recordWarning(fmt.Sprintf("worker-%d 無法建立連線 (已降級由其他連線接手): %v", workerID, err))
					return
				}
				defer wClient.Close()
			}

			for task := range taskCh {
				if ctx.Err() != nil {
					recordFailure(task.remote.Path, ctx.Err())
					continue
				}
				if _, err := wClient.DownloadFileWithProgress(ctx, task.remote.Path, outRoot, task.relPath, pb); err != nil {
					recordFailure(task.remote.Path, err)
					continue
				}
				pb.IncFile()
			}
		})
	}

	wg.Wait()
	pb.Stop()

	return batchResult{
		downloadedFiles: int(pb.doneFiles.Load()),
		downloadedBytes: pb.doneBytes.Load(),
		failures:        failures,
		workerWarnings:  warnings,
	}
}
