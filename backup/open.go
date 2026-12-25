package backup

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"google.golang.org/protobuf/proto"

	pb "github.com/chencohensolutions/push-to-talk-server-go/proto/pttv1"
)

// Opening what the phones sealed, with the key of that one file. The formats are the app's (sharedLogic
// media/MediaCrypto.kt and talk/ClipCrypto.kt) and change only together with it; the tests open fixtures it sealed.

const (
	// A shared picture's or video's file: AES-256-GCM in chunks of mediaChunk bytes, the last one shorter.
	mediaChunk  = 64 << 10
	gcmTag      = 16
	sealedChunk = mediaChunk + gcmTag
	keyBytes    = 32
	// maxVoice is the biggest voice message file read (it is opened in memory): about 6 hours.
	maxVoice = 64 << 20
)

// errNotOpened is a file its key doesn't open: another key, or damaged, or not what it was said to be.
var errNotOpened = errors.New("the key doesn't open the file")

// plain is an opened file: its size, and its bytes from any offset.
type plain interface {
	Size() int64
	From(offset int64) io.Reader
}

// openMedia opens a shared picture's or video's file of size sealed bytes, chunk by chunk as it is read. cut says that
// it may end without its last chunk: a film its phone never came back to end (blobs.Meta.Live).
func openMedia(r io.ReaderAt, size int64, key []byte, blob string, cut bool) (plain, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	m := &mediaFile{r: r, aead: aead, blob: blob, chunks: (size + sealedChunk - 1) / sealedChunk}
	rest := size - (m.chunks-1)*sealedChunk // of the last chunk
	if size < gcmTag || (rest < gcmTag && !cut) {
		return nil, errNotOpened
	}
	if cut {
		// It ends where the phone was cut off: at its own end when that arrived, or else after the last whole chunk.
		if m.lastLen = int(rest); rest >= gcmTag {
			if _, err := m.chunk(m.chunks - 1); err == nil {
				m.size = size - m.chunks*gcmTag
				return m, nil
			}
		}
		m.open = true
		if m.chunks = size / sealedChunk; m.chunks == 0 {
			return nil, errNotOpened
		}
		m.lastLen = sealedChunk
		m.size = m.chunks * mediaChunk
		return m, nil
	}
	m.lastLen = int(rest)
	m.size = size - m.chunks*gcmTag
	return m, nil
}

type mediaFile struct {
	r       io.ReaderAt
	aead    cipher.AEAD
	blob    string
	chunks  int64
	lastLen int  // the last chunk's sealed bytes
	open    bool // no chunk says it is the last
	size    int64
}

func (m *mediaFile) Size() int64 { return m.size }

func (m *mediaFile) chunk(i int64) ([]byte, error) {
	last := i == m.chunks-1
	sealed := make([]byte, sealedChunk)
	if last {
		sealed = sealed[:m.lastLen]
	}
	if n, err := m.r.ReadAt(sealed, i*sealedChunk); n < len(sealed) {
		return nil, fmt.Errorf("reading the file: %w", err)
	}
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[4:], uint64(i))
	flag := 0
	if last && !m.open {
		flag = 1
	}
	out, err := m.aead.Open(sealed[:0], nonce, sealed, fmt.Appendf(nil, "talk media v1|%s|%d|%d", m.blob, i, flag))
	if err != nil {
		return nil, errNotOpened
	}
	return out, nil
}

func (m *mediaFile) From(offset int64) io.Reader {
	return &mediaReader{m: m, next: offset / mediaChunk, skip: int(offset % mediaChunk)}
}

type mediaReader struct {
	m    *mediaFile
	next int64
	skip int
	left []byte
}

func (r *mediaReader) Read(p []byte) (int, error) {
	for len(r.left) == 0 {
		if r.next >= r.m.chunks {
			return 0, io.EOF
		}
		chunk, err := r.m.chunk(r.next)
		if err != nil {
			return 0, err
		}
		r.next++
		r.left, r.skip = chunk[min(r.skip, len(chunk)):], 0
	}
	n := copy(p, r.left)
	r.left = r.left[n:]
	return n, nil
}

// inMemory is a small opened file.
type inMemory []byte

func (b inMemory) Size() int64 { return int64(len(b)) }
func (b inMemory) From(offset int64) io.Reader {
	return bytes.NewReader(b[min(offset, int64(len(b))):])
}

// openVoice opens a voice message (records of a length and a ClipSegment, each sealed Opus packets) as an Ogg Opus
// file, which any player opens, and answers how long it lasts. The same message makes the same bytes every time.
func openVoice(r io.Reader, key []byte, blob string) (inMemory, int64, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, 0, err
	}
	data, err := io.ReadAll(io.LimitReader(r, maxVoice+1))
	if err != nil {
		return nil, 0, err
	}
	if len(data) > maxVoice {
		return nil, 0, fmt.Errorf("%w: a voice message over %d MB", errNotOpened, maxVoice>>20)
	}
	var packets [][]byte
	for index, ended := uint32(0), false; len(data) > 0; index++ {
		if ended || len(data) < 4 {
			return nil, 0, errNotOpened
		}
		n := int64(binary.BigEndian.Uint32(data))
		if n > int64(len(data)-4) {
			return nil, 0, errNotOpened
		}
		var segment pb.ClipSegment
		if err := proto.Unmarshal(data[4:4+n], &segment); err != nil || segment.Index != index {
			return nil, 0, errNotOpened
		}
		data = data[4+n:]
		ended = segment.Last
		nonce := make([]byte, 12)
		binary.BigEndian.PutUint32(nonce[8:], index)
		flag := 0
		if ended {
			flag = 1
		}
		opened, err := aead.Open(nil, nonce, segment.Ciphertext, fmt.Appendf(nil, "ptt clip v1|%s|%d|%d", blob, index, flag))
		if err != nil {
			return nil, 0, errNotOpened
		}
		for len(opened) > 0 {
			if len(opened) < 2 {
				return nil, 0, errNotOpened
			}
			n := int(binary.BigEndian.Uint16(opened))
			if n == 0 || n > len(opened)-2 {
				return nil, 0, errNotOpened
			}
			packets = append(packets, opened[2:2+n])
			opened = opened[2+n:]
		}
	}
	if len(packets) == 0 {
		return nil, 0, errNotOpened
	}
	serial := sha256.Sum256([]byte(blob))
	file, samples := oggOpus(packets, binary.LittleEndian.Uint32(serial[:]))
	return file, max(0, samples-opusPreSkip) / 48, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != keyBytes {
		return nil, errNotOpened
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// hashOf reads p whole, which also checks that every chunk opens.
func hashOf(p plain) (string, error) {
	h := sha256.New()
	n, err := io.Copy(h, p.From(0))
	if err != nil {
		return "", err
	}
	if n != p.Size() {
		return "", errNotOpened
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
