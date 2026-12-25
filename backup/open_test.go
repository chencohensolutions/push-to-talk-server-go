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
	"os/exec"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/chencohensolutions/push-to-talk-server-go/discovery"
	pb "github.com/chencohensolutions/push-to-talk-server-go/proto/pttv1"
)

const testBlob = "000102030405060708090a0b0c0d0e0f"

func testKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	return key
}

func pattern(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(i * 7)
	}
	return out
}

func seal(key, nonce []byte, aad string, plain []byte) []byte {
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	return aead.Seal(nil, nonce, plain, []byte(aad))
}

// sealMedia seals as the app's MediaCrypto.sealAll does.
func sealMedia(plain []byte) []byte {
	var out []byte
	for i := 0; ; i++ {
		n := min(len(plain), mediaChunk)
		last := 0
		if n == len(plain) {
			last = 1
		}
		nonce := binary.BigEndian.AppendUint64(make([]byte, 4), uint64(i))
		out = append(out, seal(testKey(), nonce, fmt.Sprintf("talk media v1|%s|%d|%d", testBlob, i, last), plain[:n])...)
		if plain = plain[n:]; last == 1 {
			return out
		}
	}
}

// sealVoice seals as the app's ClipCrypto and ClipRecords do.
func sealVoice(segments ...[][]byte) []byte {
	var out []byte
	for i, packets := range segments {
		var plain []byte
		for _, p := range packets {
			plain = append(binary.BigEndian.AppendUint16(plain, uint16(len(p))), p...)
		}
		last := 0
		if i == len(segments)-1 {
			last = 1
		}
		nonce := binary.BigEndian.AppendUint32(make([]byte, 8), uint32(i))
		record, _ := proto.Marshal(&pb.ClipSegment{Index: uint32(i), Last: last == 1,
			Ciphertext: seal(testKey(), nonce, fmt.Sprintf("ptt clip v1|%s|%d|%d", testBlob, i, last), plain)})
		out = append(binary.BigEndian.AppendUint32(out, uint32(len(record))), record...)
	}
	return out
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestAMediaFileOpens(t *testing.T) {
	for _, n := range []int{0, 1, mediaChunk - 1, mediaChunk, mediaChunk + 1, 3*mediaChunk + 5} {
		want := pattern(n)
		sealed := sealMedia(want)
		p, err := openMedia(bytes.NewReader(sealed), int64(len(sealed)), testKey(), testBlob, false)
		if err != nil || p.Size() != int64(n) {
			t.Fatalf("%d bytes: %v", n, err)
		}
		for _, from := range []int{0, 1, n / 2, max(0, n-1), n} {
			got, err := io.ReadAll(p.From(int64(min(from, n))))
			if err != nil || !bytes.Equal(got, want[min(from, n):]) {
				t.Fatalf("%d bytes from %d: %d bytes, %v", n, from, len(got), err)
			}
		}
		if got, err := hashOf(p); err != nil || got != sum(want) {
			t.Fatalf("%d bytes: its hash: %v", n, err)
		}
	}
}

// The app's own tests seal these same bytes with this key and check these same hashes (MediaCryptoTest,
// ClipCryptoTest: "the server opens what we seal"), so a change of either side's format fails there or here.
func TestTheAppsFormat(t *testing.T) {
	if got := sum(sealMedia(pattern(100000))); got != "addafd08bf5aa2fa7e2c52c40e4e1c53c0185e41e3b4e9e487814ccd1e65fc03" {
		t.Errorf("a media file seals to %s", got)
	}
	if got := sum(sealVoice([][]byte{{0xf8, 1, 2}, {0xf8, 3}}, [][]byte{{0xf8, 4, 5, 6}})); got != "d9da289aaeb4f9b42b471ea3d00dd93747cb062f117d0b74f9a40551e9b5f7ba" {
		t.Errorf("a voice message seals to %s", got)
	}
}

func TestADamagedMediaFileDoesNotOpen(t *testing.T) {
	sealed := sealMedia(pattern(2*mediaChunk + 100))
	check := func(what string, data, key []byte, blob string) {
		p, err := openMedia(bytes.NewReader(data), int64(len(data)), key, blob, false)
		if err == nil {
			_, err = hashOf(p)
		}
		if !errors.Is(err, errNotOpened) {
			t.Errorf("%s: %v", what, err)
		}
	}
	other := testKey()
	other[0]++
	changed := bytes.Clone(sealed)
	changed[sealedChunk+5]++
	check("another key", sealed, other, testBlob)
	check("a short key", sealed, other[:16], testBlob)
	check("another blob", sealed, testKey(), strings.Repeat("0", 32))
	check("a changed byte", changed, testKey(), testBlob)
	check("cut at a chunk", sealed[:2*sealedChunk], testKey(), testBlob)
	check("cut in a chunk", sealed[:len(sealed)-1], testKey(), testBlob)
	check("nothing", nil, testKey(), testBlob)
}

// A film whose phone never came back to end it opens as far as whole chunks came.
func TestAFilmLeftUnfinishedOpens(t *testing.T) {
	want := pattern(2*mediaChunk + 100)
	sealed := sealMedia(want)
	for size, plain := range map[int]int{len(sealed): len(want), len(sealed) - 1: 2 * mediaChunk, 2*sealedChunk + 3: 2 * mediaChunk,
		2 * sealedChunk: 2 * mediaChunk, sealedChunk: mediaChunk} {
		p, err := openMedia(bytes.NewReader(sealed), int64(size), testKey(), testBlob, true)
		if err != nil {
			t.Fatalf("%d sealed bytes: %v", size, err)
		}
		if got, err := hashOf(p); err != nil || got != sum(want[:plain]) {
			t.Fatalf("%d sealed bytes: %d plain, %v", size, p.Size(), err)
		}
	}
	if _, err := openMedia(bytes.NewReader(sealed), sealedChunk-1, testKey(), testBlob, true); !errors.Is(err, errNotOpened) {
		t.Fatalf("less than a chunk: %v", err)
	}
}

// silence is a 20 ms Opus packet of silence (CELT, full band).
var silence = []byte{0xf8, 0xff, 0xfe}

func TestAVoiceMessageBecomesAnOggFile(t *testing.T) {
	var segments [][][]byte
	for range 15 { // 3 seconds, ten packets a segment
		var packets [][]byte
		for range 10 {
			packets = append(packets, silence)
		}
		segments = append(segments, packets)
	}
	sealed := sealVoice(segments...)
	file, ms, err := openVoice(bytes.NewReader(sealed), testKey(), testBlob)
	if err != nil || ms != 2993 { // less the pre-skip
		t.Fatalf("%d ms, %v", ms, err)
	}
	again, _, _ := openVoice(bytes.NewReader(sealed), testKey(), testBlob)
	if !bytes.Equal(file, again) {
		t.Fatal("the same message made two different files: Journal would keep both")
	}
	// Every page says how long it is and has the right checksum; the last one ends the stream.
	pages, packets := 0, 0
	for rest := []byte(file); len(rest) > 0; pages++ {
		segments := int(rest[26])
		size := 27 + segments
		for _, n := range rest[27 : 27+segments] {
			size += int(n)
			if n < 255 {
				packets++
			}
		}
		page := bytes.Clone(rest[:size])
		crc := binary.LittleEndian.Uint32(page[22:])
		copy(page[22:26], make([]byte, 4))
		if string(page[:4]) != "OggS" || oggCRC(page) != crc || binary.LittleEndian.Uint32(page[18:]) != uint32(pages) {
			t.Fatalf("page %d is wrong", pages)
		}
		if rest = rest[size:]; (page[5]&4 != 0) != (len(rest) == 0) {
			t.Fatalf("page %d: flags %d", pages, page[5])
		}
	}
	if pages != 5 || packets != 152 {
		t.Fatalf("%d pages, %d packets", pages, packets)
	}

	ffprobe, err := exec.LookPath("ffmpeg")
	if err != nil {
		t.Skip("no ffmpeg to play it with")
	}
	cmd := exec.Command(ffprobe, "-v", "error", "-i", "pipe:0", "-f", "s16le", "-ar", "48000", "-ac", "1", "pipe:1")
	cmd.Stdin = bytes.NewReader(file)
	var said bytes.Buffer
	cmd.Stderr = &said
	played, err := cmd.Output()
	if err != nil || said.Len() > 0 || len(played) < 2*48*2900 {
		t.Fatalf("ffmpeg played %d ms: %v %s", len(played)/96, err, said.String())
	}
}

func TestADamagedVoiceMessageDoesNotOpen(t *testing.T) {
	whole := sealVoice([][]byte{silence}, [][]byte{silence}, [][]byte{silence})
	one := len(whole) / 3
	changed := bytes.Clone(whole)
	changed[len(changed)-8]++
	for what, data := range map[string][]byte{"nothing": nil, "cut in a record": whole[:one+3], "its first part missing": whole[one:],
		"a changed byte": changed, "a huge length": {0xff, 0xff, 0xff, 0xff, 1}, "more after its end": append(bytes.Clone(whole), whole...)} {
		if _, _, err := openVoice(bytes.NewReader(data), testKey(), testBlob); !errors.Is(err, errNotOpened) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestOpusPacketsLastWhatTheySay(t *testing.T) {
	for _, c := range []struct {
		packet []byte
		want   int64
	}{{[]byte{0xf8}, 960}, {[]byte{0xf9}, 1920}, {[]byte{0xfb, 3}, 2880}, {[]byte{0x08}, 960}, {[]byte{0x18}, 2880},
		{[]byte{0x68}, 960}, {[]byte{0x80}, 120}, {[]byte{0xfb}, 0}, {nil, 0}} {
		if got := opusSamples(c.packet); got != c.want {
			t.Errorf("%x: %d samples, not %d", c.packet, got, c.want)
		}
	}
}

func TestOnlyAJournalsAddressesAreDialed(t *testing.T) {
	for address, ok := range map[string]bool{"192.168.50.2:56398": true, "203.0.113.4:443": true, "[2001:db8::1]:56398": true,
		"127.0.0.1:56398": false, "[::1]:8082": false, "[::ffff:127.0.0.1]:80": false, "0.0.0.0:80": false,
		"169.254.169.254:80": false, "[fe80::1]:80": false, "224.0.0.1:80": false, "localhost:80": false, "": false} {
		if dialable(address) != ok {
			t.Errorf("dialable(%q) = %v", address, !ok)
		}
	}
}

func TestOnlyJournalsLinksAreTaken(t *testing.T) {
	id := discovery.FormatID(strings.Repeat("ab", 32))
	i, err := parseInvite("ptt://journal?code=ABCD2345&id=" + id + "&address=https%3A%2F%2F192.168.50.2%3A56398&user=hen")
	if err != nil || i.code != "ABCD2345" || i.fingerprint != strings.Repeat("ab", 32) || i.addresses[0] != "192.168.50.2:56398" {
		t.Fatalf("a good link: %+v %v", i, err)
	}
	for _, link := range []string{"", "https://example.com", "ptt://enroll?code=ABCD", "ptt://journal", "ptt://journal?code=ABCD2345&id=nonsense",
		"ptt://journal?code=ABCD2345&id=" + id} {
		if _, err := parseInvite(link); err == nil {
			t.Errorf("%q was taken", link)
		}
	}
}
