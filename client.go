package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type SFTPClient struct {
	*sftp.Client
	sshConn *ssh.Client
	timeout time.Duration
}

func Dial(ctx context.Context, addr, user, pass string, timeout time.Duration, hostKeyCallback ssh.HostKeyCallback) (*SFTPClient, error) {
	if hostKeyCallback == nil {
		hostKeyCallback = ssh.InsecureIgnoreHostKey()
	}

	rawConn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("TCP 連線失敗: %w", err)
	}
	if timeout > 0 {
		_ = rawConn.SetDeadline(time.Now().Add(timeout))
	}
	stop := context.AfterFunc(ctx, func() { _ = rawConn.SetDeadline(time.Now()) })

	c, chans, reqs, err := ssh.NewClientConn(rawConn, addr, &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{
			ssh.Password(pass),
			ssh.KeyboardInteractive(func(_, _ string, q []string, _ []bool) ([]string, error) {
				return slices.Repeat([]string{pass}, len(q)), nil
			}),
		},
		HostKeyCallback: hostKeyCallback,
		Timeout:         timeout,
	})
	if err != nil {
		stop()
		_ = rawConn.Close()
		return nil, fmt.Errorf("SSH 連線/驗證失敗: %w", err)
	}

	sshClient := ssh.NewClient(c, chans, reqs)
	sftpClient, err := sftp.NewClient(
		sshClient,
		sftp.UseFstat(true),
		sftp.MaxConcurrentRequestsPerFile(16),
	)
	stop()
	if err != nil {
		_ = sshClient.Close()
		return nil, fmt.Errorf("開啟 SFTP 子系統失敗: %w", err)
	}
	_ = rawConn.SetDeadline(time.Time{})
	return &SFTPClient{Client: sftpClient, sshConn: sshClient, timeout: timeout}, nil
}

func (c *SFTPClient) readDir(ctx context.Context, dir string) ([]os.FileInfo, error) {
	if c.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, max(c.timeout, 60*time.Second))
		defer cancel()
	}
	return c.ReadDirContext(ctx, dir)
}

func (c *SFTPClient) DownloadFile(ctx context.Context, remotePath string, root *os.Root, relPath string, progress io.Writer) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	src, err := c.Open(remotePath)
	if err != nil {
		return 0, fmt.Errorf("開啟遠端檔案 %q 失敗: %w", remotePath, err)
	}
	defer src.Close()

	if dir := filepath.Dir(relPath); dir != "." {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			return 0, fmt.Errorf("建立本機資料夾 %q 失敗: %w", dir, err)
		}
	}

	tmpPath := relPath + ".part"
	outFile, err := root.Create(tmpPath)
	if err != nil {
		return 0, fmt.Errorf("建立本機暫存檔 %q 失敗: %w", tmpPath, err)
	}

	stop := context.AfterFunc(ctx, func() { _ = src.Close() })
	var dst io.Writer = outFile
	if progress != nil {
		dst = io.MultiWriter(outFile, progress)
	}
	written, copyErr := io.Copy(dst, src)
	stop()
	closeErr := outFile.Close()

	if err := cmp.Or(copyErr, closeErr); err != nil {
		_ = root.Remove(tmpPath)
		if ctx.Err() != nil {
			return written, ctx.Err()
		}
		return written, fmt.Errorf("接收檔案內容失敗: %w", err)
	}
	if err := root.Rename(tmpPath, relPath); err != nil {
		_ = root.Remove(tmpPath)
		return written, fmt.Errorf("寫入本機檔案 %q 失敗: %w", relPath, err)
	}
	return written, nil
}

func (c *SFTPClient) Close() error {
	var sftpErr, sshErr error
	if c.Client != nil {
		sftpErr, c.Client = c.Client.Close(), nil
	}
	if c.sshConn != nil {
		sshErr, c.sshConn = c.sshConn.Close(), nil
	}
	return errors.Join(sftpErr, sshErr)
}
