// Package recording stores H.264 access units in encrypted segment files.
//
// File layout: <dir>/<camera>/<start-unix-ms>.ecr.age
// Plaintext container "ECR1" (inside age):
//
//	magic "ECR1" | u8 version=1 | u16 len | camera-id | u64 start-unix-ms
//	repeated: u64 pts-ms | u8 flags (bit0 = keyframe) | u32 len | Annex-B access unit
//
// Encryption: filippo.io/age (hybrid ML-KEM-768 + X25519 recipient, ChaCha20-Poly1305 STREAM). The writer only
// needs the public recipient; plaintext never touches the disk.
package recording

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
)

const magic = "ECR1"

// Ext is the segment file extension.
const Ext = ".ecr.age"

// Keys holds the recording identity (private) and recipient (public).
type Keys struct {
	Identity  *age.HybridIdentity
	Recipient *age.HybridRecipient
}

// LoadOrCreateKeys loads the age identity from path or creates one (0600).
func LoadOrCreateKeys(path string) (*Keys, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		id, err := age.GenerateHybridIdentity()
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, []byte(id.String()+"\n"), 0o600); err != nil {
			return nil, err
		}
		return &Keys{Identity: id, Recipient: id.Recipient()}, nil
	}
	if err != nil {
		return nil, err
	}
	id, err := age.ParseHybridIdentity(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("recording key: %w", err)
	}
	return &Keys{Identity: id, Recipient: id.Recipient()}, nil
}

// Writer writes one segment.
type Writer struct {
	f     *os.File
	enc   io.WriteCloser
	bw    *bufio.Writer
	Path  string
	Start time.Time
	Bytes int64
	n     int
}

var reID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// Create opens a new encrypted segment for camera.
func Create(dir, camera string, start time.Time, rcpt age.Recipient) (*Writer, error) {
	if !reID.MatchString(camera) {
		return nil, errors.New("invalid camera id")
	}
	cdir := filepath.Join(dir, camera)
	if err := os.MkdirAll(cdir, 0o700); err != nil {
		return nil, err
	}
	p := filepath.Join(cdir, strconv.FormatInt(start.UnixMilli(), 10)+Ext+".part")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	enc, err := age.Encrypt(f, rcpt)
	if err != nil {
		f.Close()
		os.Remove(p)
		return nil, err
	}
	w := &Writer{f: f, enc: enc, bw: bufio.NewWriterSize(enc, 256<<10), Path: p, Start: start}
	hdr := []byte(magic)
	hdr = append(hdr, 1)
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(camera)))
	hdr = append(hdr, camera...)
	hdr = binary.BigEndian.AppendUint64(hdr, uint64(start.UnixMilli()))
	if _, err := w.bw.Write(hdr); err != nil {
		w.Abort()
		return nil, err
	}
	return w, nil
}

// WriteAU appends one access unit (Annex-B) at pts relative to segment start.
func (w *Writer) WriteAU(pts time.Duration, key bool, annexb []byte) error {
	var h [13]byte
	binary.BigEndian.PutUint64(h[0:8], uint64(pts.Milliseconds()))
	if key {
		h[8] = 1
	}
	binary.BigEndian.PutUint32(h[9:13], uint32(len(annexb)))
	if _, err := w.bw.Write(h[:]); err != nil {
		return err
	}
	if _, err := w.bw.Write(annexb); err != nil {
		return err
	}
	w.Bytes += int64(len(annexb) + 13)
	w.n++
	return nil
}

// Close finalises the segment (renames .part → final).
func (w *Writer) Close() error {
	if err := w.bw.Flush(); err != nil {
		w.Abort()
		return err
	}
	if err := w.enc.Close(); err != nil {
		w.Abort()
		return err
	}
	if err := w.f.Sync(); err != nil {
		w.f.Close()
		return err
	}
	if err := w.f.Close(); err != nil {
		return err
	}
	if w.n == 0 {
		return os.Remove(w.Path)
	}
	return os.Rename(w.Path, strings.TrimSuffix(w.Path, ".part"))
}

// Abort discards the segment.
func (w *Writer) Abort() {
	w.f.Close()
	os.Remove(w.Path)
}

// Frame is one decoded record.
type Frame struct {
	PTS    time.Duration
	Key    bool
	AnnexB []byte
}

// Reader decrypts and parses a segment.
type Reader struct {
	f      *os.File
	r      *bufio.Reader
	Camera string
	Start  time.Time
}

// Open decrypts the segment at path with the identity.
func Open(path string, id age.Identity) (*Reader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	dec, err := age.Decrypt(f, id)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	r := &Reader{f: f, r: bufio.NewReaderSize(dec, 256<<10)}
	hdr := make([]byte, 7)
	if _, err := io.ReadFull(r.r, hdr); err != nil || string(hdr[:4]) != magic || hdr[4] != 1 {
		f.Close()
		return nil, errors.New("not an ECR1 segment")
	}
	n := binary.BigEndian.Uint16(hdr[5:7])
	cam := make([]byte, n)
	if _, err := io.ReadFull(r.r, cam); err != nil {
		f.Close()
		return nil, err
	}
	var ts [8]byte
	if _, err := io.ReadFull(r.r, ts[:]); err != nil {
		f.Close()
		return nil, err
	}
	r.Camera = string(cam)
	r.Start = time.UnixMilli(int64(binary.BigEndian.Uint64(ts[:])))
	return r, nil
}

// Next returns the next frame or io.EOF.
func (r *Reader) Next() (*Frame, error) {
	var h [13]byte
	if _, err := io.ReadFull(r.r, h[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, io.EOF
		}
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[9:13])
	if n > 16<<20 {
		return nil, errors.New("frame too large")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r.r, buf); err != nil {
		return nil, err
	}
	return &Frame{PTS: time.Duration(binary.BigEndian.Uint64(h[0:8])) * time.Millisecond, Key: h[8]&1 == 1, AnnexB: buf}, nil
}

// Close closes the file.
func (r *Reader) Close() error { return r.f.Close() }

// Segment describes a finished segment file.
type Segment struct {
	ID     string    `json:"id"` // "<camera>/<start-ms>"
	Camera string    `json:"camera"`
	Start  time.Time `json:"start"`
	End    time.Time `json:"end"` // approximate: modification time
	Bytes  int64     `json:"bytes"`
	path   string
}

// Path returns the file path.
func (s Segment) Path() string { return s.path }

// List returns finished segments for camera (newest first).
func List(dir, camera string) ([]Segment, error) {
	if !reID.MatchString(camera) {
		return nil, errors.New("invalid camera id")
	}
	ents, err := os.ReadDir(filepath.Join(dir, camera))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Segment
	for _, e := range ents {
		name := e.Name()
		if !strings.HasSuffix(name, Ext) {
			continue
		}
		ms, err := strconv.ParseInt(strings.TrimSuffix(name, Ext), 10, 64)
		if err != nil {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, Segment{ID: camera + "/" + strconv.FormatInt(ms, 10), Camera: camera, Start: time.UnixMilli(ms).UTC(),
			End: info.ModTime().UTC(), Bytes: info.Size(), path: filepath.Join(dir, camera, name)})
	}
	slices.SortFunc(out, func(a, b Segment) int { return b.Start.Compare(a.Start) })
	return out, nil
}

// Resolve maps a segment ID to a path, rejecting traversal.
func Resolve(dir, id string) (string, error) {
	parts := strings.Split(id, "/")
	if len(parts) != 2 || !reID.MatchString(parts[0]) {
		return "", errors.New("invalid recording id")
	}
	if _, err := strconv.ParseInt(parts[1], 10, 64); err != nil {
		return "", errors.New("invalid recording id")
	}
	p := filepath.Join(dir, parts[0], parts[1]+Ext)
	if _, err := os.Stat(p); err != nil {
		return "", errors.New("recording not found")
	}
	return p, nil
}

// Prune deletes segments older than maxAge or beyond maxBytes (oldest first). Returns count.
func Prune(dir, camera string, maxAge time.Duration, maxBytes int64) (int, error) {
	segs, err := List(dir, camera)
	if err != nil {
		return 0, err
	}
	var total int64
	removed := 0
	for _, s := range segs { // newest first
		total += s.Bytes
		if (maxAge > 0 && time.Since(s.Start) > maxAge) || (maxBytes > 0 && total > maxBytes) {
			if err := os.Remove(s.path); err == nil {
				removed++
			}
		}
	}
	return removed, nil
}

// PruneParts removes unfinished segments (".part") older than maxAge, left behind by a crash or a
// hard kill (review 02 N-08). Their content is not playable without a final authenticated close.
func PruneParts(dir, camera string, maxAge time.Duration) int {
	cdir := filepath.Join(dir, camera)
	entries, err := os.ReadDir(cdir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), Ext+".part") {
			continue
		}
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > maxAge {
			if os.Remove(filepath.Join(cdir, e.Name())) == nil {
				n++
			}
		}
	}
	return n
}
