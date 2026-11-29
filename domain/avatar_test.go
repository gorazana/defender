package domain

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"testing"
)

func TestAvatarAcceptsOnlyBoundedCompletePNGAndJPEG(t *testing.T) {
	for _, format := range []string{"png", "jpeg"} {
		t.Run(format, func(t *testing.T) {
			img := image.NewRGBA(image.Rect(0, 0, 8, 8))
			img.Set(0, 0, color.RGBA{R: 255, A: 255})
			var data bytes.Buffer
			if format == "png" {
				_ = png.Encode(&data, img)
			} else {
				_ = jpeg.Encode(&data, img, nil)
			}
			avatar, err := PrepareAvatar(data.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			if avatar.MediaType != "image/"+format {
				t.Fatalf("media type = %q", avatar.MediaType)
			}
			if _, _, err := image.Decode(bytes.NewReader(avatar.Data)); err != nil {
				t.Fatal(err)
			}
			if _, err := PrepareAvatar(data.Bytes()[:data.Len()/2]); !errors.Is(err, ErrAvatarInvalid) {
				t.Fatalf("truncated image: %v", err)
			}
		})
	}
	for _, data := range [][]byte{nil, []byte("<svg xmlns='http://www.w3.org/2000/svg'/>"), []byte("GIF89a"), bytes.Repeat([]byte{0}, MaxAvatarBytes+1)} {
		if _, err := PrepareAvatar(data); !errors.Is(err, ErrAvatarInvalid) {
			t.Fatalf("invalid image accepted: %v", err)
		}
	}
	var large bytes.Buffer
	if err := png.Encode(&large, image.NewGray(image.Rect(0, 0, MaxAvatarDimension+1, 1))); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareAvatar(large.Bytes()); !errors.Is(err, ErrAvatarInvalid) {
		t.Fatalf("unbounded dimensions: %v", err)
	}
}
