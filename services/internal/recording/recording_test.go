package recording

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func newKeys(t *testing.T) *Keys {
	t.Helper()
	k, err := LoadOrCreateKeys(filepath.Join(t.TempDir(), "rec.agekey"))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

type au struct {
	pts  time.Duration
	key  bool
	data []byte
}

func writeSegment(t *testing.T, dir, cam string, start time.Time, k *Keys, aus []au) string {
	t.Helper()
	w, err := Create(dir, cam, start, k.Recipient)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(w.Path, ".part") {
		t.Fatalf("writer should use .part, got %s", w.Path)
	}
	for _, a := range aus {
		if err := w.WriteAU(a.pts, a.key, a.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(w.Path, ".part")
}

func sampleAUs(n, size int) []au {
	out := make([]au, n)
	for i := range out {
		d := bytes.Repeat([]byte{byte(i)}, size)
		copy(d, []byte{0, 0, 0, 1, 0x65})
		out[i] = au{pts: time.Duration(i*50) * time.Millisecond, key: i%20 == 0, data: d}
	}
	return out
}

func TestKeysPersist(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k", "rec.agekey")
	a, err := LoadOrCreateKeys(p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreateKeys(p)
	if err != nil {
		t.Fatal(err)
	}
	if a.Recipient.String() != b.Recipient.String() {
		t.Fatal("reloaded key differs")
	}
	if !strings.HasPrefix(a.Recipient.String(), "age1pq1") {
		t.Fatalf("expected hybrid post-quantum recipient, got %.12s…", a.Recipient.String())
	}
	_ = os.WriteFile(p, []byte("garbage"), 0o600)
	if _, err := LoadOrCreateKeys(p); err == nil {
		t.Fatal("garbage key accepted")
	}
}

func TestRoundtrip(t *testing.T) {
	dir := t.TempDir()
	k := newKeys(t)
	start := time.UnixMilli(1796850000000)
	aus := sampleAUs(200, 3000) // ~600 KB, spans many 64 KiB age chunks
	path := writeSegment(t, dir, "CAM-01", start, k, aus)
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte("ECR1")) || bytes.Contains(raw, []byte("CAM-01")) {
		t.Fatal("plaintext container visible on disk")
	}
	if _, err := os.Stat(path + ".part"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(".part left behind")
	}
	r, err := Open(path, k.Identity)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.Camera != "CAM-01" || !r.Start.Equal(start) {
		t.Fatalf("header %s %v", r.Camera, r.Start)
	}
	for i, want := range aus {
		f, err := r.Next()
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if f.PTS != want.pts || f.Key != want.key || !bytes.Equal(f.AnnexB, want.data) {
			t.Fatalf("frame %d mismatch", i)
		}
	}
	if _, err := r.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
}

func TestEmptySegmentRemoved(t *testing.T) {
	dir := t.TempDir()
	k := newKeys(t)
	w, err := Create(dir, "CAM-01", time.Now(), k.Recipient)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	segs, _ := List(dir, "CAM-01")
	ents, _ := os.ReadDir(filepath.Join(dir, "CAM-01"))
	if len(segs) != 0 || len(ents) != 0 {
		t.Fatalf("empty segment kept: %d %d", len(segs), len(ents))
	}
}

func TestAbortLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	k := newKeys(t)
	w, _ := Create(dir, "CAM-01", time.Now(), k.Recipient)
	_ = w.WriteAU(0, true, []byte{0, 0, 0, 1, 0x65})
	w.Abort()
	ents, _ := os.ReadDir(filepath.Join(dir, "CAM-01"))
	if len(ents) != 0 {
		t.Fatal("abort left files")
	}
}

func TestWrongIdentityCannotDecrypt(t *testing.T) {
	dir := t.TempDir()
	k := newKeys(t)
	other := newKeys(t)
	path := writeSegment(t, dir, "CAM-01", time.Now(), k, sampleAUs(5, 100))
	if _, err := Open(path, other.Identity); err == nil {
		t.Fatal("decrypted with the wrong identity")
	}
}

// readAll returns the number of frames read and the terminal error.
func readAll(path string, k *Keys) (int, error) {
	r, err := Open(path, k.Identity)
	if err != nil {
		return 0, err
	}
	defer r.Close()
	n := 0
	for {
		_, err := r.Next()
		if err != nil {
			return n, err
		}
		n++
	}
}

func TestTamperDetected(t *testing.T) {
	dir := t.TempDir()
	k := newKeys(t)
	path := writeSegment(t, dir, "CAM-01", time.Now(), k, sampleAUs(200, 3000))
	orig, _ := os.ReadFile(path)
	cases := []struct {
		name string
		mut  func([]byte) []byte
	}{
		{"bit flip in body", func(b []byte) []byte { b[len(b)/2] ^= 1; return b }},
		{"bit flip near end", func(b []byte) []byte { b[len(b)-5] ^= 0x40; return b }},
		{"bit flip in header", func(b []byte) []byte { b[40] ^= 1; return b }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "x"+Ext)
			_ = os.WriteFile(p, c.mut(append([]byte(nil), orig...)), 0o600)
			n, err := readAll(p, k)
			if err == nil || errors.Is(err, io.EOF) {
				t.Fatalf("tampering not detected (read %d frames, err=%v)", n, err)
			}
		})
	}
}

// Truncation must not be mistaken for a clean end of segment. age's STREAM construction marks
// the final chunk, so any truncation is detectable; the reader must surface it.
func TestTruncationDetected(t *testing.T) {
	dir := t.TempDir()
	k := newKeys(t)
	path := writeSegment(t, dir, "CAM-01", time.Now(), k, sampleAUs(200, 3000))
	orig, _ := os.ReadFile(path)
	const chunk = 64*1024 + 16 // age STREAM ciphertext chunk size
	hdrEnd := bytes.Index(orig, []byte("\n---"))
	hdrEnd = hdrEnd + bytes.IndexByte(orig[hdrEnd+1:], '\n') + 2 // after the header MAC line
	bodyStart := hdrEnd + 16                                       // 16-byte payload nonce
	cuts := map[string]int{
		"mid chunk":            len(orig) / 2,
		"drop last 1 byte":     len(orig) - 1,
		"exact chunk boundary": bodyStart + 3*chunk,
	}
	for name, cut := range cuts {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "x"+Ext)
			_ = os.WriteFile(p, orig[:cut], 0o600)
			n, err := readAll(p, k)
			if err == nil || errors.Is(err, io.EOF) {
				t.Fatalf("truncation at %d/%d reported as clean EOF after %d frames", cut, len(orig), n)
			}
		})
	}
}

func TestResolve(t *testing.T) {
	dir := t.TempDir()
	k := newKeys(t)
	start := time.UnixMilli(1796850000000)
	writeSegment(t, dir, "CAM-01", start, k, sampleAUs(2, 10))
	good := "CAM-01/" + strconv.FormatInt(start.UnixMilli(), 10)
	if p, err := Resolve(dir, good); err != nil || !strings.HasPrefix(p, dir) {
		t.Fatalf("resolve good: %v", err)
	}
	// a file planted outside the camera dir
	_ = os.WriteFile(filepath.Join(dir, "1"+Ext), []byte("x"), 0o600)
	bad := []string{
		"", "CAM-01", "../x/1", "CAM-01/../1", "a/b/c", "CAM-01/abc", "CAM-01/1.5", "CAM-01/",
		"/CAM-01/1", "CAM-01\\..\\1/1", "..//1", "CAM-01/99999", ".. /1", "CAM 01/1",
		strings.Repeat("A", 33) + "/1",
	}
	for _, b := range bad {
		if _, err := Resolve(dir, b); err == nil {
			t.Errorf("accepted %q", b)
		}
	}
}

func TestCreateRejectsBadCamera(t *testing.T) {
	k := newKeys(t)
	for _, c := range []string{"", "../x", "a/b", "a b", strings.Repeat("x", 33)} {
		if _, err := Create(t.TempDir(), c, time.Now(), k.Recipient); err == nil {
			t.Errorf("accepted camera %q", c)
		}
		if _, err := List(t.TempDir(), c); err == nil {
			t.Errorf("List accepted camera %q", c)
		}
	}
}

func TestListAndPrune(t *testing.T) {
	dir := t.TempDir()
	k := newKeys(t)
	now := time.Now()
	var starts []time.Time
	for i := 0; i < 5; i++ { // 5h, 4h, ... 1h old
		s := now.Add(-time.Duration(5-i) * time.Hour).Truncate(time.Millisecond)
		starts = append(starts, s)
		writeSegment(t, dir, "CAM-01", s, k, sampleAUs(10, 1000))
	}
	_ = os.WriteFile(filepath.Join(dir, "CAM-01", "junk.txt"), []byte("x"), 0o600)
	segs, err := List(dir, "CAM-01")
	if err != nil || len(segs) != 5 {
		t.Fatalf("list: %d %v", len(segs), err)
	}
	if !segs[0].Start.Equal(starts[4]) {
		t.Fatal("not newest first")
	}
	if s, _ := List(dir, "CAM-99"); len(s) != 0 {
		t.Fatal("missing camera should list nothing")
	}
	// age: everything older than 3.5h goes (2 segments)
	n, err := Prune(dir, "CAM-01", 210*time.Minute, 0)
	if err != nil || n != 2 {
		t.Fatalf("age prune removed %d (%v)", n, err)
	}
	segs, _ = List(dir, "CAM-01")
	if len(segs) != 3 {
		t.Fatalf("after age prune: %d", len(segs))
	}
	// size: keep only what fits into ~2 segments
	n, err = Prune(dir, "CAM-01", 0, segs[0].Bytes+segs[1].Bytes)
	if err != nil || n != 1 {
		t.Fatalf("size prune removed %d (%v)", n, err)
	}
	segs, _ = List(dir, "CAM-01")
	if len(segs) != 2 || !segs[0].Start.Equal(starts[4]) || !segs[1].Start.Equal(starts[3]) {
		t.Fatal("size prune removed the wrong (non-oldest) segments")
	}
}
