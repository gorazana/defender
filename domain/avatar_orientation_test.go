package domain

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/jpeg"
	"testing"
)

func TestAvatarJPEGOrientations(t *testing.T) {
	// The six distinct blocks catch mirrored and transposed rotations as well
	// as dimension changes. These layouts are the displayed EXIF orientations.
	cases := []struct {
		name        string
		orientation uint16
		rows        []string
	}{
		{"normal", 1, []string{"ABC", "DEF"}},
		{"mirror-horizontal", 2, []string{"CBA", "FED"}},
		{"rotate-180", 3, []string{"FED", "CBA"}},
		{"mirror-vertical", 4, []string{"DEF", "ABC"}},
		{"transpose", 5, []string{"AD", "BE", "CF"}},
		{"rotate-90", 6, []string{"DA", "EB", "FC"}},
		{"transverse", 7, []string{"FC", "EB", "DA"}},
		{"rotate-270", 8, []string{"CF", "BE", "AD"}},
	}
	orders := []struct {
		name  string
		order binary.ByteOrder
	}{
		{"little-endian", binary.LittleEndian},
		{"big-endian", binary.BigEndian},
	}
	for _, order := range orders {
		for _, tc := range cases {
			t.Run(order.name+"/"+tc.name, func(t *testing.T) {
				metadata := avatarTestEXIF(order.order, tc.orientation)
				data := avatarTestJPEG(t, metadata)
				avatarTestLayout(t, data, tc.rows)
			})
		}
	}
}

func TestAvatarJPEGMalformedEXIF(t *testing.T) {
	cases := []struct {
		name        string
		cutAt       int
		offset      int
		replacement []byte
	}{
		{name: "truncated-signature", cutAt: 5},
		{name: "truncated-header", cutAt: 13},
		{name: "invalid-byte-order", offset: 6, replacement: []byte("XI")},
		{name: "invalid-magic", offset: 8, replacement: []byte{43}},
		{name: "offset-in-header", offset: 10, replacement: []byte{2}},
		{name: "offset-outside-segment", offset: 10, replacement: []byte{0xff, 0xff, 0xff, 0xff}},
		{name: "truncated-entry-count", cutAt: 15},
		{name: "truncated-entry", cutAt: 25},
		{name: "truncated-next-ifd", cutAt: 31},
		{name: "oversized-entry-count", offset: 14, replacement: []byte{0xff, 0xff}},
		{name: "wrong-value-type", offset: 18, replacement: []byte{4}},
		{name: "wrong-value-count", offset: 20, replacement: []byte{2}},
		{name: "zero-orientation", offset: 24, replacement: []byte{0}},
		{name: "unknown-orientation", offset: 24, replacement: []byte{9}},
		{name: "missing-orientation-tag", offset: 16, replacement: []byte{0x13}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			metadata := avatarTestEXIF(binary.LittleEndian, 6)
			if tc.cutAt > 0 {
				metadata = metadata[:tc.cutAt]
			}
			copy(metadata[tc.offset:], tc.replacement)
			avatarTestLayout(t, avatarTestJPEG(t, metadata), []string{"ABC", "DEF"})
		})
	}
}

func TestAvatarJPEGOrientationSkipsOtherMetadataAndDoesNotFollowIFDs(t *testing.T) {
	metadata := avatarTestEXIF(binary.LittleEndian, 8)
	// A cyclic next-IFD pointer must never be followed to a thumbnail image.
	binary.LittleEndian.PutUint32(metadata[28:32], 8)
	data := avatarTestJPEG(t, []byte("http://ns.adobe.com/xap/1.0/\x00unrelated"), metadata)
	avatarTestLayout(t, data, []string{"CF", "BE", "AD"})
}

func TestAvatarJPEGOrientationUsesIFDOffsetAndSkipsUnrelatedTags(t *testing.T) {
	base := avatarTestEXIF(binary.LittleEndian, 6)
	metadata := make([]byte, 48)
	copy(metadata, base[:14])
	binary.LittleEndian.PutUint32(metadata[10:14], 12)
	binary.LittleEndian.PutUint16(metadata[18:20], 2)
	// A camera-make tag precedes orientation in an IFD after four padding bytes.
	binary.LittleEndian.PutUint16(metadata[20:22], 0x010f)
	binary.LittleEndian.PutUint16(metadata[22:24], 2)
	binary.LittleEndian.PutUint32(metadata[24:28], 4)
	copy(metadata[28:32], "test")
	copy(metadata[32:44], base[16:28])
	avatarTestLayout(t, avatarTestJPEG(t, metadata), []string{"DA", "EB", "FC"})
}

func TestAvatarJPEGOrientationIgnoresThumbnailIFD(t *testing.T) {
	base := avatarTestEXIF(binary.LittleEndian, 6)
	metadata := make([]byte, 50)
	copy(metadata, base)
	// IFD0 has no orientation. The linked thumbnail's orientation is irrelevant.
	binary.LittleEndian.PutUint16(metadata[16:18], 0x010f)
	binary.LittleEndian.PutUint32(metadata[28:32], 26)
	binary.LittleEndian.PutUint16(metadata[32:34], 1)
	copy(metadata[34:46], base[16:28])
	avatarTestLayout(t, avatarTestJPEG(t, metadata), []string{"ABC", "DEF"})
}

func avatarTestEXIF(order binary.ByteOrder, orientation uint16) []byte {
	data := make([]byte, 32)
	copy(data, "Exif\x00\x00")
	copy(data[6:], "II")
	if order == binary.BigEndian {
		copy(data[6:], "MM")
	}
	order.PutUint16(data[8:10], 42)
	order.PutUint32(data[10:14], 8)
	order.PutUint16(data[14:16], 1)
	order.PutUint16(data[16:18], 0x0112)
	order.PutUint16(data[18:20], 3)
	order.PutUint32(data[20:24], 1)
	order.PutUint16(data[24:26], orientation)
	return data
}

func avatarTestJPEG(t *testing.T, metadata ...[]byte) []byte {
	t.Helper()
	img := image.NewGray(image.Rect(0, 0, 48, 32))
	for y := 0; y < 32; y++ {
		for x := 0; x < 48; x++ {
			block := (y/16)*3 + x/16
			img.SetGray(x, y, color.Gray{Y: uint8(30 + block*35)})
		}
	}
	var encoded bytes.Buffer
	if err := jpeg.Encode(&encoded, img, &jpeg.Options{Quality: 100}); err != nil {
		t.Fatal(err)
	}
	data := append([]byte(nil), encoded.Bytes()[:2]...)
	for _, segment := range metadata {
		data = append(data, 0xff, 0xe1, byte((len(segment)+2)>>8), byte(len(segment)+2))
		data = append(data, segment...)
	}
	return append(data, encoded.Bytes()[2:]...)
}

func avatarTestLayout(t *testing.T, data []byte, rows []string) {
	t.Helper()
	avatar, err := PrepareAvatar(data)
	if err != nil {
		t.Fatal(err)
	}
	if avatar.MediaType != "image/jpeg" || len(avatar.Data) > MaxAvatarBytes {
		t.Fatalf("invalid canonical image: type %q, bytes %d", avatar.MediaType, len(avatar.Data))
	}
	if bytes.Contains(avatar.Data, []byte("Exif\x00\x00")) {
		t.Fatal("canonical JPEG retained EXIF metadata")
	}
	img, err := jpeg.Decode(bytes.NewReader(avatar.Data))
	if err != nil {
		t.Fatal(err)
	}
	wantBounds := image.Rect(0, 0, len(rows[0])*16, len(rows)*16)
	if img.Bounds() != wantBounds {
		t.Fatalf("bounds = %v, want %v", img.Bounds(), wantBounds)
	}
	for y, row := range rows {
		for x, label := range row {
			want := 30 + int(label-'A')*35
			got := int(color.GrayModel.Convert(img.At(x*16+8, y*16+8)).(color.Gray).Y)
			if got < want-3 || got > want+3 {
				t.Errorf("block (%d, %d) = %d, want %c (%d)", x, y, got, label, want)
			}
		}
	}
}
