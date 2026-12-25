package backup

import (
	"encoding/binary"
)

// opusPreSkip is what a player drops of the start, in 48 kHz samples: the phones' encoder's delay (the app's
// OpusCodec.kt says the same).
const opusPreSkip = 312

// oggOpus is packets (48 kHz mono Opus) as an Ogg Opus file (RFC 7845), a page a second, and how many samples it holds.
func oggOpus(packets [][]byte, serial uint32) ([]byte, int64) {
	w := oggWriter{serial: serial}
	head := append([]byte("OpusHead"), 1, 1)
	head = binary.LittleEndian.AppendUint16(head, opusPreSkip)
	head = binary.LittleEndian.AppendUint32(head, 48000)
	head = append(head, 0, 0, 0)
	w.page([][]byte{head}, 0, false)
	tags := append([]byte("OpusTags"), 4, 0, 0, 0)
	tags = append(tags, "Talk"...)
	tags = append(tags, 0, 0, 0, 0)
	w.page([][]byte{tags}, 0, false)

	var samples, paged int64
	var page [][]byte
	segments := 0
	for i, p := range packets {
		// A page holds at most 255 segments of 255 bytes; a packet takes one more than its whole 255s.
		need := len(p)/255 + 1
		if len(page) > 0 && (samples-paged >= 48000 || segments+need > 255) {
			w.page(page, samples, false)
			page, segments, paged = nil, 0, samples
		}
		page = append(page, p)
		segments += need
		samples += opusSamples(p)
		if i == len(packets)-1 {
			w.page(page, samples, true)
		}
	}
	return w.out, samples
}

// opusSamples is how long a packet lasts at 48 kHz, from its first bytes (RFC 6716, section 3.1).
func opusSamples(packet []byte) int64 {
	if len(packet) == 0 {
		return 0
	}
	config := packet[0] >> 3
	var frame int64
	switch {
	case config < 12: // SILK: 10, 20, 40, 60 ms
		frame = []int64{480, 960, 1920, 2880}[config&3]
	case config < 16: // hybrid: 10, 20 ms
		frame = []int64{480, 960}[config&1]
	default: // CELT: 2.5, 5, 10, 20 ms
		frame = []int64{120, 240, 480, 960}[config&3]
	}
	switch packet[0] & 3 {
	case 0:
		return frame
	case 1, 2:
		return 2 * frame
	}
	if len(packet) < 2 {
		return 0
	}
	return int64(packet[1]&0x3f) * frame
}

type oggWriter struct {
	out    []byte
	serial uint32
	number uint32
}

func (w *oggWriter) page(packets [][]byte, granule int64, last bool) {
	var lacing, body []byte
	for _, p := range packets {
		for n := len(p); ; n -= 255 {
			lacing = append(lacing, byte(min(n, 255)))
			if n < 255 {
				break
			}
		}
		body = append(body, p...)
	}
	flags := byte(0)
	if w.number == 0 {
		flags |= 2 // the stream's first page
	}
	if last {
		flags |= 4
	}
	page := append([]byte("OggS"), 0, flags)
	page = binary.LittleEndian.AppendUint64(page, uint64(granule))
	page = binary.LittleEndian.AppendUint32(page, w.serial)
	page = binary.LittleEndian.AppendUint32(page, w.number)
	page = append(page, 0, 0, 0, 0, byte(len(lacing)))
	page = append(page, lacing...)
	page = append(page, body...)
	binary.LittleEndian.PutUint32(page[22:], oggCRC(page))
	w.out = append(w.out, page...)
	w.number++
}

// oggCRC is Ogg's checksum: CRC-32 with the usual polynomial, but not reflected and starting from 0.
func oggCRC(data []byte) uint32 {
	var crc uint32
	for _, b := range data {
		crc = crc<<8 ^ oggTable[byte(crc>>24)^b]
	}
	return crc
}

var oggTable = func() (t [256]uint32) {
	for i := range t {
		r := uint32(i) << 24
		for range 8 {
			if r&0x80000000 != 0 {
				r = r<<1 ^ 0x04c11db7
			} else {
				r <<= 1
			}
		}
		t[i] = r
	}
	return
}()
