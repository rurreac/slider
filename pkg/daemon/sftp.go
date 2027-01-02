package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/rurreac/slider/pkg/operator"

	"github.com/rurreac/slider/pkg/conf"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// SftpEntry is one directory entry projected to the frontend.
type SftpEntry struct {
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	Mode     string `json:"mode"`
	IsDir    bool   `json:"is_dir"`
	Modified string `json:"modified"`
}

// SftpListing is a directory listing at a resolved absolute path.
type SftpListing struct {
	Path    string      `json:"path"`
	Entries []SftpEntry `json:"entries"`
}

// Sftp runs file operations against an agent over a relay-opened SFTP channel.
// Each operation opens a fresh channel and SFTP client, mirroring Slider's
// NewSftpClient (open the "sftp" channel, wrap it with sftp.NewClientPipe).
type Sftp struct {
	resolve  func(handle string) (*operator.Client, error)
	ssh      *SSHManager
	progress func(TransferProgress)

	// cancels holds the running transfers by id, for Cancel.
	mu      sync.Mutex
	cancels map[string]context.CancelFunc
}

// SetSSH attaches the Direct SSH manager so SFTP works on Direct SSH hosts.
func (s *Sftp) SetSSH(m *SSHManager) { s.ssh = m }

// errCancelled is what a transfer returns once Cancel stopped it.
var errCancelled = errors.New("transfer cancelled")

// track registers a transfer's cancel func under its id. The returned
// release func unregisters it; the caller defers it. A nil tracker (no id)
// cannot be cancelled.
func (s *Sftp) track(t *progressTracker) func() {
	if t == nil {
		return func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.ctx = ctx
	s.mu.Lock()
	if s.cancels == nil {
		s.cancels = make(map[string]context.CancelFunc)
	}
	s.cancels[t.cur.Xfer] = cancel
	s.mu.Unlock()
	return func() {
		cancel()
		s.mu.Lock()
		delete(s.cancels, t.cur.Xfer)
		s.mu.Unlock()
	}
}

// Cancel stops a running transfer by id. It reports whether one was found;
// the transfer itself returns errCancelled to its caller, and the file it
// was writing is removed.
func (s *Sftp) Cancel(xfer string) bool {
	s.mu.Lock()
	cancel, ok := s.cancels[xfer]
	s.mu.Unlock()
	if ok {
		cancel()
	}
	return ok
}

// NewSftp builds an SFTP manager. progress, when set, receives the ticks of
// every download or upload that carries a transfer id.
func NewSftp(resolve func(handle string) (*operator.Client, error), progress func(TransferProgress)) *Sftp {
	return &Sftp{resolve: resolve, progress: progress}
}

// TransferProgress is one progress tick for a transfer the frontend queued,
// published on the event bus as a "transfer" event. Done and Total count
// bytes over the whole tree when the transfer is a directory; File is the
// entry being copied right now.
type TransferProgress struct {
	Xfer       string `json:"xfer"`
	File       string `json:"file"`
	Done       int64  `json:"done"`
	Total      int64  `json:"total"`
	FilesDone  int    `json:"files_done"`
	FilesTotal int    `json:"files_total"`
}

// progressInterval caps how often a transfer reports while bytes flow. The
// start and every file boundary always report.
const progressInterval = 100 * time.Millisecond

// progressTracker counts one transfer's bytes and throttles its reports, the
// way the console's get/put print a line per megabyte. A nil tracker is
// valid and does nothing, so the copy paths need no checks.
type progressTracker struct {
	report func(TransferProgress)
	now    func() time.Time
	ctx    context.Context // done once the transfer is cancelled; nil = not cancellable
	mu     sync.Mutex
	cur    TransferProgress
	last   time.Time
}

// err reports errCancelled once the transfer has been cancelled. The copy
// loops check it between files, and the wrappers on every chunk.
func (t *progressTracker) err() error {
	if t == nil || t.ctx == nil || t.ctx.Err() == nil {
		return nil
	}
	return errCancelled
}

func newProgressTracker(xfer string, report func(TransferProgress)) *progressTracker {
	if xfer == "" || report == nil {
		return nil
	}
	return &progressTracker{report: report, now: time.Now, cur: TransferProgress{Xfer: xfer}}
}

// begin records the totals and reports once, so the UI learns the size
// before any byte moves.
func (t *progressTracker) begin(total int64, files int) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.cur.Total, t.cur.FilesTotal = total, files
	t.emitLocked()
	t.mu.Unlock()
}

// file names the entry about to be copied.
func (t *progressTracker) file(name string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.cur.File = name
	t.mu.Unlock()
}

// add counts n copied bytes and reports once the interval has passed.
func (t *progressTracker) add(n int) {
	if t == nil || n <= 0 {
		return
	}
	t.mu.Lock()
	t.cur.Done += int64(n)
	if t.now().Sub(t.last) >= progressInterval {
		t.emitLocked()
	}
	t.mu.Unlock()
}

// fileDone marks the current file complete and always reports.
func (t *progressTracker) fileDone() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.cur.FilesDone++
	t.emitLocked()
	t.mu.Unlock()
}

func (t *progressTracker) emitLocked() {
	t.last = t.now()
	t.report(t.cur)
}

// progressWriter counts what passes through to w. Wrapping the destination
// of a download keeps sftp.File's WriteTo, and its concurrent reads, in play.
type progressWriter struct {
	w io.Writer
	t *progressTracker
}

func (p *progressWriter) Write(b []byte) (int, error) {
	n, err := p.w.Write(b)
	p.t.add(n)
	if err == nil {
		err = p.t.err()
	}
	return n, err
}

// progressReader counts what is read from r. Wrapping the source of an
// upload keeps sftp.File's ReadFrom, and its concurrent writes, in play.
type progressReader struct {
	r io.Reader
	t *progressTracker
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	p.t.add(n)
	if err == nil {
		err = p.t.err()
	}
	return n, err
}

// with opens an SFTP client to a session, runs fn, and tears it down.
func (s *Sftp) with(hub string, id int64, fn func(*sftp.Client) error) error {
	if hub == sshHubHandle && s.ssh != nil {
		cli, _, err := s.ssh.Client(id)
		if err != nil {
			return err
		}
		sc, cErr := sftp.NewClient(cli)
		if cErr != nil {
			return fmt.Errorf("sftp client: %w", cErr)
		}
		defer func() { _ = sc.Close() }()
		return fn(sc)
	}
	cli, err := s.resolve(hub)
	if err != nil {
		return err
	}
	ch, reqs, oErr := cli.OpenerFor(id).OpenChannel(conf.SSHChannelSFTP, nil)
	if oErr != nil {
		return fmt.Errorf("open sftp channel: %w", oErr)
	}
	go ssh.DiscardRequests(reqs)
	defer func() { _ = ch.Close() }()

	sc, cErr := sftp.NewClientPipe(ch, ch)
	if cErr != nil {
		return fmt.Errorf("sftp client: %w", cErr)
	}
	defer func() { _ = sc.Close() }()
	return fn(sc)
}

// List returns a directory listing; an empty path resolves to the home dir.
func (s *Sftp) List(hub string, id int64, dir string) (SftpListing, error) {
	var out SftpListing
	err := s.with(hub, id, func(sc *sftp.Client) error {
		if dir == "" {
			if wd, wErr := sc.Getwd(); wErr == nil && wd != "" {
				dir = wd
			} else {
				dir = "."
			}
		}
		infos, rErr := sc.ReadDir(dir)
		if rErr != nil {
			return rErr
		}
		out.Path = dir
		for _, fi := range infos {
			out.Entries = append(out.Entries, SftpEntry{
				Name:     fi.Name(),
				Size:     fi.Size(),
				Mode:     fi.Mode().String(),
				IsDir:    fi.IsDir(),
				Modified: fi.ModTime().Format(time.RFC3339),
			})
		}
		return nil
	})
	// Directories first, then case-insensitive by name.
	sort.Slice(out.Entries, func(i, j int) bool {
		if out.Entries[i].IsDir != out.Entries[j].IsDir {
			return out.Entries[i].IsDir
		}
		return out.Entries[i].Name < out.Entries[j].Name
	})
	return out, err
}

// Stat returns file info for a remote path.
func (s *Sftp) Stat(hub string, id int64, p string) (os.FileInfo, error) {
	var fi os.FileInfo
	err := s.with(hub, id, func(sc *sftp.Client) error {
		var sErr error
		fi, sErr = sc.Stat(p)
		return sErr
	})
	return fi, err
}

// Mkdir creates a directory.
func (s *Sftp) Mkdir(hub string, id int64, dir string) error {
	return s.with(hub, id, func(sc *sftp.Client) error { return sc.Mkdir(dir) })
}

// Rename moves/renames a remote path (used for same-side drag within the hub).
func (s *Sftp) Rename(hub string, id int64, from, to string) error {
	return s.with(hub, id, func(sc *sftp.Client) error { return sc.Rename(from, to) })
}

// Remove deletes a file, or a directory and everything inside it.
func (s *Sftp) Remove(hub string, id int64, p string) error {
	return s.with(hub, id, func(sc *sftp.Client) error {
		fi, sErr := sc.Lstat(p)
		if sErr != nil {
			return sErr
		}
		if fi.IsDir() {
			return removeTree(sc, p)
		}
		return sc.Remove(p)
	})
}

// removeTree deletes a remote directory recursively. Symlinks are removed as
// links (Lstat), never followed.
func removeTree(sc *sftp.Client, dir string) error {
	entries, err := sc.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		child := path.Join(dir, e.Name())
		if e.IsDir() && e.Mode()&os.ModeSymlink == 0 {
			if err := removeTree(sc, child); err != nil {
				return err
			}
			continue
		}
		if err := sc.Remove(child); err != nil {
			return err
		}
	}
	return sc.RemoveDirectory(dir)
}

// Download copies a remote file or directory tree into localDir, keeping its
// base name. Returns the local path written. A non-empty xfer id makes the
// copy report progress through the manager's progress callback.
func (s *Sftp) Download(hub string, id int64, remote, localDir, xfer string) (string, error) {
	target := filepath.Join(localDir, path.Base(remote))
	err := s.with(hub, id, func(sc *sftp.Client) error {
		fi, sErr := sc.Stat(remote)
		if sErr != nil {
			return sErr
		}
		t := newProgressTracker(xfer, s.progress)
		defer s.track(t)()
		if t != nil {
			total, files, wErr := remoteTreeSize(sc, remote, fi)
			if wErr != nil {
				return wErr
			}
			t.begin(total, files)
		}
		return downloadTree(sc, remote, target, fi.IsDir(), t)
	})
	return target, err
}

// remoteTreeSize sums the bytes and counts the files under a remote path, so
// a directory transfer reports one total for the whole tree.
func remoteTreeSize(sc *sftp.Client, remote string, fi os.FileInfo) (int64, int, error) {
	if !fi.IsDir() {
		return fi.Size(), 1, nil
	}
	entries, err := sc.ReadDir(remote)
	if err != nil {
		return 0, 0, err
	}
	var bytes int64
	var files int
	for _, e := range entries {
		b, f, wErr := remoteTreeSize(sc, path.Join(remote, e.Name()), e)
		if wErr != nil {
			return 0, 0, wErr
		}
		bytes += b
		files += f
	}
	return bytes, files, nil
}

// downloadTree recursively copies a remote path to a local path.
func downloadTree(sc *sftp.Client, remote, local string, isDir bool, t *progressTracker) error {
	if isDir {
		if err := os.MkdirAll(local, 0o755); err != nil {
			return err
		}
		entries, err := sc.ReadDir(remote)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := downloadTree(sc, path.Join(remote, e.Name()), filepath.Join(local, e.Name()), e.IsDir(), t); err != nil {
				return err
			}
		}
		return nil
	}
	if err := t.err(); err != nil {
		return err
	}
	rf, oErr := sc.Open(remote)
	if oErr != nil {
		return oErr
	}
	defer func() { _ = rf.Close() }()
	if err := os.MkdirAll(filepath.Dir(local), 0o755); err != nil {
		return err
	}
	lf, cErr := os.Create(local)
	if cErr != nil {
		return cErr
	}
	defer func() { _ = lf.Close() }()
	t.file(path.Base(remote))
	if _, err := io.Copy(&progressWriter{w: lf, t: t}, rf); err != nil {
		if errors.Is(err, errCancelled) { // leave no half-written file behind
			_ = lf.Close()
			_ = os.Remove(local)
		}
		return err
	}
	t.fileDone()
	return nil
}

// Put uploads a local file or directory tree into a remote directory, keeping
// its base name. Returns the uploaded base name. A non-empty xfer id makes
// the copy report progress through the manager's progress callback.
func (s *Sftp) Put(hub string, id int64, local, remoteDir, xfer string) (string, error) {
	name := filepath.Base(local)
	err := s.with(hub, id, func(sc *sftp.Client) error {
		t := newProgressTracker(xfer, s.progress)
		defer s.track(t)()
		if t != nil {
			total, files, wErr := localTreeSize(local)
			if wErr != nil {
				return wErr
			}
			t.begin(total, files)
		}
		return uploadTree(sc, local, path.Join(remoteDir, name), t)
	})
	return name, err
}

// localTreeSize is remoteTreeSize for a local path. It walks the way
// uploadTree does (Stat, then ReadDir) so the two agree on what counts.
func localTreeSize(local string) (int64, int, error) {
	fi, sErr := os.Stat(local)
	if sErr != nil {
		return 0, 0, sErr
	}
	if !fi.IsDir() {
		return fi.Size(), 1, nil
	}
	entries, rErr := os.ReadDir(local)
	if rErr != nil {
		return 0, 0, rErr
	}
	var bytes int64
	var files int
	for _, e := range entries {
		b, f, wErr := localTreeSize(filepath.Join(local, e.Name()))
		if wErr != nil {
			return 0, 0, wErr
		}
		bytes += b
		files += f
	}
	return bytes, files, nil
}

// uploadTree recursively copies a local path to a remote path.
func uploadTree(sc *sftp.Client, local, remote string, t *progressTracker) error {
	fi, sErr := os.Stat(local)
	if sErr != nil {
		return sErr
	}
	if fi.IsDir() {
		if err := sc.MkdirAll(remote); err != nil {
			return err
		}
		entries, rErr := os.ReadDir(local)
		if rErr != nil {
			return rErr
		}
		for _, e := range entries {
			if err := uploadTree(sc, filepath.Join(local, e.Name()), path.Join(remote, e.Name()), t); err != nil {
				return err
			}
		}
		return nil
	}
	if err := t.err(); err != nil {
		return err
	}
	lf, oErr := os.Open(local)
	if oErr != nil {
		return oErr
	}
	defer func() { _ = lf.Close() }()
	rf, cErr := sc.Create(remote)
	if cErr != nil {
		return cErr
	}
	defer func() { _ = rf.Close() }()
	t.file(fi.Name())
	if _, err := io.Copy(rf, &progressReader{r: lf, t: t}); err != nil {
		if errors.Is(err, errCancelled) {
			_ = rf.Close()
			_ = sc.Remove(remote)
		}
		return err
	}
	t.fileDone()
	return nil
}

// Host is one side of a host-to-host copy: a session on a hub (ID 0 is the
// hub host itself).
type Host struct {
	Hub string `json:"hub"`
	ID  int64  `json:"id"`
}

// Copy streams a file or directory tree from one host into a directory on
// another, keeping its base name. Bytes pass through this process, never
// the disk, so a copy is bounded by the slower of the two tunnels. Returns
// the copied base name. A non-empty xfer id makes it report progress.
func (s *Sftp) Copy(src Host, srcPath string, dst Host, dstDir, xfer string) (string, error) {
	name := path.Base(srcPath)
	err := s.with(src.Hub, src.ID, func(from *sftp.Client) error {
		return s.with(dst.Hub, dst.ID, func(to *sftp.Client) error {
			fi, sErr := from.Stat(srcPath)
			if sErr != nil {
				return sErr
			}
			t := newProgressTracker(xfer, s.progress)
			defer s.track(t)()
			if t != nil {
				total, files, wErr := remoteTreeSize(from, srcPath, fi)
				if wErr != nil {
					return wErr
				}
				t.begin(total, files)
			}
			return copyTree(from, to, srcPath, path.Join(dstDir, name), fi.IsDir(), t)
		})
	})
	return name, err
}

// copyTree recursively copies a path from one SFTP client to another.
func copyTree(from, to *sftp.Client, src, dst string, isDir bool, t *progressTracker) error {
	if isDir {
		if err := to.MkdirAll(dst); err != nil {
			return err
		}
		entries, err := from.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := copyTree(from, to, path.Join(src, e.Name()), path.Join(dst, e.Name()), e.IsDir(), t); err != nil {
				return err
			}
		}
		return nil
	}
	if err := t.err(); err != nil {
		return err
	}
	rf, oErr := from.Open(src)
	if oErr != nil {
		return oErr
	}
	defer func() { _ = rf.Close() }()
	if err := to.MkdirAll(path.Dir(dst)); err != nil {
		return err
	}
	wf, cErr := to.Create(dst)
	if cErr != nil {
		return cErr
	}
	defer func() { _ = wf.Close() }()
	t.file(path.Base(src))
	// Neither side's fast path applies between two sftp.Files (WriteTo wants
	// a plain io.Writer, ReadFrom a plain io.Reader), so the wrapper counts
	// the bytes io.Copy moves through its buffer.
	if _, err := io.Copy(wf, &progressReader{r: rf, t: t}); err != nil {
		if errors.Is(err, errCancelled) {
			_ = wf.Close()
			_ = to.Remove(dst)
		}
		return err
	}
	t.fileDone()
	return nil
}

// TreeEntry is one file or directory under a transferred tree: Path is
// relative to the tree root (slash-separated, for display), Full is the
// absolute path on its side (for copying).
type TreeEntry struct {
	Path  string `json:"path"`
	Full  string `json:"full"`
	Size  int64  `json:"size"`
	IsDir bool   `json:"is_dir"`
}

// TreeListing is the flattened contents of a directory, depth first, capped
// at treeLimit entries when listed for display.
type TreeListing struct {
	Path      string      `json:"path"`
	Entries   []TreeEntry `json:"entries"`
	Truncated bool        `json:"truncated"`
}

// treeLimit caps a tree listing shown in the UI; conflict checks walk
// without a cap.
const treeLimit = 2000

// walkRemote flattens a remote directory into out, depth first. A limit of 0
// means no cap; otherwise the walk stops at limit entries and reports true.
func walkRemote(sc *sftp.Client, root, rel string, limit int, out *[]TreeEntry) (bool, error) {
	entries, err := sc.ReadDir(path.Join(root, rel))
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		if limit > 0 && len(*out) >= limit {
			return true, nil
		}
		p := path.Join(rel, e.Name())
		*out = append(*out, TreeEntry{Path: p, Full: path.Join(root, p), Size: e.Size(), IsDir: e.IsDir()})
		if e.IsDir() {
			if trunc, wErr := walkRemote(sc, root, p, limit, out); wErr != nil || trunc {
				return trunc, wErr
			}
		}
	}
	return false, nil
}

// walkLocal is walkRemote for a local directory.
func walkLocal(root, rel string, limit int, out *[]TreeEntry) (bool, error) {
	entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		if limit > 0 && len(*out) >= limit {
			return true, nil
		}
		p := path.Join(rel, e.Name())
		te := TreeEntry{Path: p, Full: filepath.Join(root, filepath.FromSlash(p)), IsDir: e.IsDir()}
		if fi, iErr := e.Info(); iErr == nil {
			te.Size = fi.Size()
		}
		*out = append(*out, te)
		if e.IsDir() {
			if trunc, wErr := walkLocal(root, p, limit, out); wErr != nil || trunc {
				return trunc, wErr
			}
		}
	}
	return false, nil
}

// Tree lists everything under a remote directory for display.
func (s *Sftp) Tree(hub string, id int64, dir string) (TreeListing, error) {
	out := TreeListing{Path: dir, Entries: []TreeEntry{}}
	err := s.with(hub, id, func(sc *sftp.Client) error {
		fi, sErr := sc.Stat(dir)
		if sErr != nil {
			return sErr
		}
		if !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", dir)
		}
		trunc, wErr := walkRemote(sc, dir, "", treeLimit, &out.Entries)
		out.Truncated = trunc
		return wErr
	})
	return out, err
}

// localTree lists everything under a local directory for display.
func localTree(dir string) (TreeListing, error) {
	out := TreeListing{Path: dir, Entries: []TreeEntry{}}
	fi, sErr := os.Stat(dir)
	if sErr != nil {
		return out, sErr
	}
	if !fi.IsDir() {
		return out, fmt.Errorf("%s is not a directory", dir)
	}
	trunc, err := walkLocal(dir, "", treeLimit, &out.Entries)
	out.Truncated = trunc
	return out, err
}

// Conflicts lists the destination paths a transfer would overwrite, so the
// UI can ask first. For a file that is the file itself when it exists; for a
// directory it is every file inside it that already exists under the
// destination (or the destination itself, when a file sits where the
// directory would go). dir is "up" (local src into a remote dir) or "down"
// (remote src into a local dir). A missing destination is no conflict.
func (s *Sftp) Conflicts(hub string, id int64, dir, src, dstDir string) ([]string, error) {
	out := []string{}
	err := s.with(hub, id, func(sc *sftp.Client) error {
		var srcTree, dstTree []TreeEntry
		switch dir {
		case "up":
			target := path.Join(dstDir, filepath.Base(src))
			fi, sErr := os.Stat(src)
			if sErr != nil {
				return sErr
			}
			tfi, tErr := sc.Lstat(target)
			if tErr != nil {
				return nil
			}
			if !fi.IsDir() || !tfi.IsDir() {
				out = append(out, target)
				return nil
			}
			if _, wErr := walkLocal(src, "", 0, &srcTree); wErr != nil {
				return wErr
			}
			if _, wErr := walkRemote(sc, target, "", 0, &dstTree); wErr != nil {
				return wErr
			}
			out = overlap(srcTree, dstTree, func(rel string) string { return path.Join(target, rel) })
		case "down":
			target := filepath.Join(dstDir, path.Base(src))
			fi, sErr := sc.Stat(src)
			if sErr != nil {
				return sErr
			}
			tfi, tErr := os.Lstat(target)
			if tErr != nil {
				return nil
			}
			if !fi.IsDir() || !tfi.IsDir() {
				out = append(out, target)
				return nil
			}
			if _, wErr := walkRemote(sc, src, "", 0, &srcTree); wErr != nil {
				return wErr
			}
			if _, wErr := walkLocal(target, "", 0, &dstTree); wErr != nil {
				return wErr
			}
			out = overlap(srcTree, dstTree, func(rel string) string { return filepath.Join(target, filepath.FromSlash(rel)) })
		default:
			return fmt.Errorf("unknown transfer direction %q", dir)
		}
		return nil
	})
	return out, err
}

// CopyConflicts is Conflicts for a host-to-host copy: what copying srcPath
// from src into dstDir on dst would overwrite.
func (s *Sftp) CopyConflicts(src Host, srcPath string, dst Host, dstDir string) ([]string, error) {
	out := []string{}
	err := s.with(src.Hub, src.ID, func(from *sftp.Client) error {
		return s.with(dst.Hub, dst.ID, func(to *sftp.Client) error {
			target := path.Join(dstDir, path.Base(srcPath))
			fi, sErr := from.Stat(srcPath)
			if sErr != nil {
				return sErr
			}
			tfi, tErr := to.Lstat(target)
			if tErr != nil {
				return nil
			}
			if !fi.IsDir() || !tfi.IsDir() {
				out = append(out, target)
				return nil
			}
			var srcTree, dstTree []TreeEntry
			if _, wErr := walkRemote(from, srcPath, "", 0, &srcTree); wErr != nil {
				return wErr
			}
			if _, wErr := walkRemote(to, target, "", 0, &dstTree); wErr != nil {
				return wErr
			}
			out = overlap(srcTree, dstTree, func(rel string) string { return path.Join(target, rel) })
			return nil
		})
	})
	return out, err
}

// overlap returns the files (not directories) present in both trees by
// relative path, in source order, mapped to full destination paths.
func overlap(src, dst []TreeEntry, full func(rel string) string) []string {
	have := make(map[string]bool, len(dst))
	for _, e := range dst {
		if !e.IsDir {
			have[e.Path] = true
		}
	}
	out := []string{}
	for _, e := range src {
		if !e.IsDir && have[e.Path] {
			out = append(out, full(e.Path))
		}
	}
	return out
}
