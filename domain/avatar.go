package domain

import (
	"bytes"
	"errors"
	"image"
	"image/jpeg"
	"image/png"
)

const MaxAvatarBytes = 2 << 20
const MaxAvatarDimension = 2048

var ErrAvatarInvalid = errors.New("invalid account image")
var ErrAvatarNotFound = errors.New("account image not found")

// Avatar is private account content, served only through the authenticated route.
type Avatar struct {
	Version   string `json:"-"`
	MediaType string `json:"-"`
	Data      []byte `json:"-"`
}

// PrepareAvatar bounds decoding, applies JPEG orientation and re-encodes the
// image to discard metadata and trailing content. Only standard PNG and JPEG
// decoders run.
func PrepareAvatar(data []byte) (Avatar, error) {
	if len(data) == 0 || len(data) > MaxAvatarBytes {
		return Avatar{}, ErrAvatarInvalid
	}
	config, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || (format != "png" && format != "jpeg") || config.Width < 1 || config.Height < 1 || config.Width > MaxAvatarDimension || config.Height > MaxAvatarDimension {
		return Avatar{}, ErrAvatarInvalid
	}
	decoded, decodedFormat, err := image.Decode(bytes.NewReader(data))
	if err != nil || decodedFormat != format {
		return Avatar{}, ErrAvatarInvalid
	}
	output := &avatarBuffer{}
	if format == "png" {
		err = png.Encode(output, decoded)
	} else {
		decoded = orientAvatar(decoded, avatarJPEGOrientation(data))
		err = jpeg.Encode(output, decoded, &jpeg.Options{Quality: 85})
	}
	if err != nil {
		return Avatar{}, ErrAvatarInvalid
	}
	return Avatar{MediaType: "image/" + format, Data: output.Bytes()}, nil
}

// Bound the encoded result as well as the input and decoded dimensions.
type avatarBuffer struct{ bytes.Buffer }

func (b *avatarBuffer) Write(data []byte) (int, error) {
	if b.Len()+len(data) > MaxAvatarBytes {
		return 0, ErrAvatarInvalid
	}
	return b.Buffer.Write(data)
}
