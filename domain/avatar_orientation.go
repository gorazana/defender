package domain

import (
	"bytes"
	"encoding/binary"
	"image"
)

// Read metadata before the image scan, within the already bounded JPEG input.
// Malformed or absent EXIF keeps the stored pixels in their original order.
func avatarJPEGOrientation(data []byte) int {
	if len(data) < 2 || data[0] != 0xff || data[1] != 0xd8 {
		return 1
	}
	for offset := 2; offset+4 <= len(data); {
		if data[offset] != 0xff {
			return 1
		}
		offset++
		for offset < len(data) && data[offset] == 0xff {
			offset++
		}
		if offset+3 > len(data) {
			return 1
		}
		marker := data[offset]
		offset++
		if marker == 0xda || marker == 0xd9 {
			return 1
		}
		size := int(binary.BigEndian.Uint16(data[offset : offset+2]))
		if size < 2 || size > len(data)-offset {
			return 1
		}
		segment := data[offset+2 : offset+size]
		if marker == 0xe1 && bytes.HasPrefix(segment, []byte("Exif\x00\x00")) {
			return avatarEXIFOrientation(segment[6:])
		}
		offset += size
	}
	return 1
}

func avatarEXIFOrientation(tiff []byte) int {
	if len(tiff) < 8 {
		return 1
	}
	var order binary.ByteOrder
	switch string(tiff[:2]) {
	case "II":
		order = binary.LittleEndian
	case "MM":
		order = binary.BigEndian
	default:
		return 1
	}
	if order.Uint16(tiff[2:4]) != 42 {
		return 1
	}
	// Validate the unsigned offset before converting it to an index, including
	// on 32-bit hosts. Keep every TIFF-relative read inside this APP1 segment.
	offset := uint64(order.Uint32(tiff[4:8]))
	if offset < 8 || offset+2 > uint64(len(tiff)) {
		return 1
	}
	ifd := tiff[int(offset):]
	entries := int(order.Uint16(ifd[:2]))
	if len(ifd) < 6 || entries > (len(ifd)-6)/12 {
		return 1
	}
	// Only IFD0 describes this image. Never follow offsets to thumbnails,
	// nested directories or their potentially cyclic chains.
	for index := 0; index < entries; index++ {
		entry := ifd[2+index*12 : 2+(index+1)*12]
		if order.Uint16(entry[:2]) != 0x0112 {
			continue
		}
		if order.Uint16(entry[2:4]) != 3 || order.Uint32(entry[4:8]) != 1 {
			return 1
		}
		orientation := int(order.Uint16(entry[8:10]))
		if orientation >= 1 && orientation <= 8 {
			return orientation
		}
		return 1
	}
	return 1
}

func orientAvatar(source image.Image, orientation int) image.Image {
	if orientation == 1 {
		return source
	}
	bounds := source.Bounds()
	width, height := bounds.Dx(), bounds.Dy()
	outputBounds := image.Rect(0, 0, width, height)
	if orientation >= 5 {
		outputBounds = image.Rect(0, 0, height, width)
	}
	output := image.NewNRGBA(outputBounds)
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			destX, destY := x, y
			switch orientation {
			case 2:
				destX = width - 1 - x
			case 3:
				destX, destY = width-1-x, height-1-y
			case 4:
				destY = height - 1 - y
			case 5:
				destX, destY = y, x
			case 6:
				destX, destY = height-1-y, x
			case 7:
				destX, destY = height-1-y, width-1-x
			case 8:
				destX, destY = y, width-1-x
			}
			output.Set(destX, destY, source.At(bounds.Min.X+x, bounds.Min.Y+y))
		}
	}
	return output
}
