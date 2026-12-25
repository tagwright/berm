// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package wire

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// gidUnchanged is the fchown gid sentinel that leaves a file's group unchanged.
// It is used when an owner names a uid with no gid, so a bare "1000" sets the
// user and leaves the group as the process default rather than guessing a gid.
const gidUnchanged = -1

// dirMode is the mode for parent directories the writer creates under a tmpfs
// root. The secret is protected by its own file mode; the directory is
// traversable so an app process under the owner uid can reach the file.
const dirMode os.FileMode = 0o755

// WriteTmpfsFile writes a single secret file at path, on tmpfs, with the given
// numeric owner and octal mode, sourcing its content from produce.
//
// produce is handed the destination file and writes the plaintext to it,
// returning the byte count. This one seam serves both delivery paths: the
// daemon-side writer passes a produce that streams the backend's decrypt output
// straight into the file descriptor (off Go's heap for a whole binary payload),
// and the client-side apply passes a produce that copies the already-decrypted
// bytes it received over the socket. Neither path writes plaintext anywhere but
// this one tmpfs file.
//
// The write is temp-then-rename within the destination's own directory, so a
// reader never observes a partial file and a failed decrypt leaves nothing
// published. When requireTmpfs is set the destination directory must be a tmpfs
// or ramfs mount or the write is refused before any plaintext is produced,
// enforcing the no-plaintext-on-persistent-disk half of the security contract.
// Production always sets requireTmpfs. A test on a CI container without a tmpfs
// mount may clear it, at the cost of that one guarantee, and must say so.
func WriteTmpfsFile(path, owner, mode string, requireTmpfs bool, produce func(io.Writer) (int64, error)) (int64, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return 0, fmt.Errorf("wire: create parent dir for %q: %w", path, err)
	}
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("wire: open parent dir for %q: %w", path, err)
	}
	defer unix.Close(fd)
	return writeTmpfsFileAt(fd, path, owner, mode, requireTmpfs, produce)
}

// writeTmpfsFileAt is WriteTmpfsFile for a caller that already holds the
// destination directory open as dirfd. The tmpfs check, the temp file and the
// rename all go through that one descriptor, so nothing that changes on the way
// to the directory can move the secret elsewhere. Only the last part of path is
// used for the write. The rest is for the error text.
func writeTmpfsFileAt(dirfd int, path, owner, mode string, requireTmpfs bool, produce func(io.Writer) (int64, error)) (int64, error) {
	uid, gid, err := parseOwner(owner)
	if err != nil {
		return 0, err
	}
	fileMode, err := parseMode(mode)
	if err != nil {
		return 0, err
	}
	if requireTmpfs {
		if err := checkTmpfs(dirfd, filepath.Dir(path)); err != nil {
			return 0, err
		}
	}

	tmpName := ".berm-" + rand.Text() + ".tmp"
	tfd, err := unix.Openat(dirfd, tmpName, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return 0, fmt.Errorf("wire: create temp for %q: %w", path, err)
	}
	tmp := os.NewFile(uintptr(tfd), tmpName)
	// From here every early return must clean up the temp so a failed delivery
	// never leaves a plaintext fragment behind.
	published := false
	defer func() {
		if !published {
			tmp.Close()
			_ = unix.Unlinkat(dirfd, tmpName, 0)
		}
	}()

	n, err := produce(tmp)
	if err != nil {
		return n, fmt.Errorf("wire: write content for %q: %w", path, err)
	}
	if err := tmp.Chmod(fileMode); err != nil {
		return n, fmt.Errorf("wire: chmod %q: %w", path, err)
	}
	if err := unix.Fchown(int(tmp.Fd()), uid, gid); err != nil {
		return n, fmt.Errorf("wire: chown %q to %s: %w", path, owner, err)
	}
	if err := tmp.Sync(); err != nil {
		return n, fmt.Errorf("wire: fsync %q: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return n, fmt.Errorf("wire: close %q: %w", path, err)
	}
	if err := unix.Renameat(dirfd, tmpName, dirfd, filepath.Base(path)); err != nil {
		return n, fmt.Errorf("wire: publish %q: %w", path, err)
	}
	published = true
	return n, nil
}

// WriteTmpfsFileInRoot is WriteTmpfsFile for a folder tree that others can write
// in: a container's root filesystem, or a volume an app shares with berm. path is
// taken as if rootfd were "/", and no link in the tree leads out of it. The folder
// is opened once, inside the root, and everything after goes through that handle.
func WriteTmpfsFileInRoot(rootfd int, path, owner, mode string, requireTmpfs bool, produce func(io.Writer) (int64, error)) (int64, error) {
	path = filepath.Join("/", path)
	dirfd, err := openDirInRoot(rootfd, filepath.Dir(path))
	if err != nil {
		return 0, err
	}
	defer unix.Close(dirfd)
	return writeTmpfsFileAt(dirfd, path, owner, mode, requireTmpfs, produce)
}

// openDirInRoot opens the absolute, clean path dir inside rootfd and creates what
// is missing of it. The kernel does the resolving, with rootfd as "/" for every
// absolute link and every "..", so another process that swaps a folder for a link
// meanwhile gains nothing. Needs Linux 5.6, except for the root itself. An older
// kernel, or a link that leads nowhere, is an error and nothing is written.
func openDirInRoot(rootfd int, dir string) (int, error) {
	if dir == "/" {
		return unix.Openat(rootfd, ".", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	}
	fd, err := openat2InRoot(rootfd, dir)
	if !errors.Is(err, unix.ENOENT) {
		return fd, err
	}
	parent, err := openDirInRoot(rootfd, filepath.Dir(dir))
	if err != nil {
		return -1, err
	}
	defer unix.Close(parent)
	// mkdirat does not follow a link at the last part, so it creates inside parent
	// or not at all.
	if err := unix.Mkdirat(parent, filepath.Base(dir), uint32(dirMode)); err != nil && !errors.Is(err, unix.EEXIST) {
		return -1, fmt.Errorf("wire: create %q in the container: %w", dir, err)
	}
	return openat2InRoot(rootfd, dir)
}

func openat2InRoot(rootfd int, dir string) (int, error) {
	how := unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	}
	// The kernel answers EAGAIN when a rename elsewhere on the host crosses a ".."
	// it is resolving, and asks to be called again.
	var fd int
	var err error
	for range 32 {
		fd, err = unix.Openat2(rootfd, dir, &how)
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) {
			break
		}
	}
	switch {
	case errors.Is(err, unix.ENOSYS):
		return -1, fmt.Errorf("wire: resolve %q in the container: the kernel has no openat2, berm needs Linux 5.6 or newer for this path: %w", dir, err)
	case err != nil:
		return -1, fmt.Errorf("wire: resolve %q in the container: %w", dir, err)
	}
	return fd, nil
}

// WriteBytesInRoot is the byte-slice convenience over WriteTmpfsFileInRoot.
func WriteBytesInRoot(rootfd int, path, owner, mode string, requireTmpfs bool, data []byte) error {
	_, err := WriteTmpfsFileInRoot(rootfd, path, owner, mode, requireTmpfs, func(w io.Writer) (int64, error) {
		n, werr := w.Write(data)
		return int64(n), werr
	})
	return err
}

// WriteBytesFile is the byte-slice convenience over WriteTmpfsFile, for content
// already in memory (a manifest, or a client applying decrypted bundle bytes).
func WriteBytesFile(path, owner, mode string, requireTmpfs bool, data []byte) error {
	_, err := WriteTmpfsFile(path, owner, mode, requireTmpfs, func(w io.Writer) (int64, error) {
		n, werr := w.Write(data)
		return int64(n), werr
	})
	return err
}

// parseOwner parses a numeric "uid" or "uid:gid" owner. A bare uid leaves the
// group unchanged. The grammar requires numeric ids only, so a non-numeric
// component is an error rather than a name lookup, keeping the writer free of
// any dependency on the container's user database.
func parseOwner(owner string) (uid, gid int, err error) {
	if owner == "" {
		return 0, 0, fmt.Errorf("wire: empty owner")
	}
	u, g, hasGid := strings.Cut(owner, ":")
	uid, err = strconv.Atoi(u)
	if err != nil {
		return 0, 0, fmt.Errorf("wire: owner uid %q is not numeric", u)
	}
	if !hasGid {
		return uid, gidUnchanged, nil
	}
	gid, err = strconv.Atoi(g)
	if err != nil {
		return 0, 0, fmt.Errorf("wire: owner gid %q is not numeric", g)
	}
	return uid, gid, nil
}

// parseMode parses an octal mode string such as "0400" or "440" into a
// FileMode, keeping only the permission bits.
func parseMode(mode string) (os.FileMode, error) {
	if mode == "" {
		return 0, fmt.Errorf("wire: empty mode")
	}
	v, err := strconv.ParseUint(mode, 8, 32)
	if err != nil {
		return 0, fmt.Errorf("wire: mode %q is not an octal string", mode)
	}
	return os.FileMode(v) & os.ModePerm, nil
}

// ErrNotTmpfs is the refusal to write a secret file to a filesystem other than
// tmpfs or ramfs. It names no value, so a caller may classify on it.
var ErrNotTmpfs = errors.New("filesystem is not tmpfs or ramfs")

// checkTmpfs confirms the open directory dirfd, named dir in the error, sits on a
// tmpfs or ramfs mount, the only backings where a secret file never touches
// persistent disk. Any other filesystem is refused. A statfs failure is refused
// too: the writer fails closed rather than write a secret to a filesystem it could
// not verify.
func checkTmpfs(dirfd int, dir string) error {
	var st unix.Statfs_t
	if err := unix.Fstatfs(dirfd, &st); err != nil {
		return fmt.Errorf("wire: statfs %q to verify tmpfs: %w", dir, err)
	}
	switch st.Type {
	case unix.TMPFS_MAGIC, unix.RAMFS_MAGIC:
		return nil
	default:
		return fmt.Errorf("wire: refusing to write secret to %q: filesystem 0x%x: %w", dir, uint64(st.Type), ErrNotTmpfs)
	}
}
