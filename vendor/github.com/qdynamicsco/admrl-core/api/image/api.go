package image

import (
	"time"
)

// Image describes a container image available on the host.
type Image struct {
	ID      string    `json:"id" cbor:"1,keyasint,omitempty"`
	Tags    []string  `json:"tags,omitempty" cbor:"2,keyasint,omitempty"`
	Created time.Time `json:"created" cbor:"3,keyasint,omitempty"`
	Size    int64     `json:"size" cbor:"4,keyasint,omitempty"`
	// Pinned is true when the image has a .pinned marker and image retention
	// will not reap it. Omitempty stays false for unpinned images so older
	// peers that do not know this field keep decoding the rest of the struct.
	Pinned bool `json:"pinned,omitempty" cbor:"5,keyasint,omitempty"`
}

// CreateImageRequest is a request to pull/cache an image on the device.
type CreateImageRequest struct {
	ImageName string `json:"imageName" cbor:"1,keyasint,omitempty"` // e.g., "docker.io/library/ubuntu:latest"
}

// ImageManifest defines the set of images that should be cached on a node.
type ImageManifest struct {
	ImageNames []string `json:"imageNames" cbor:"1,keyasint,omitempty"`
}

// GetCacheManifestRequest is a request from an edge node for its cache manifest.
type GetCacheManifestRequest struct{}

// DeleteImageRequest is a request to delete an image from the device.
type DeleteImageRequest struct {
	// The ID or name of the image to delete.
	ImageID string `json:"imageId" cbor:"1,keyasint,omitempty"`
	Force   bool   `json:"force" cbor:"2,keyasint,omitempty"`
}

// ListImagesRequest is a request to list images. It is empty for now but can be extended with filters.
type ListImagesRequest struct{}

// ListImagesResponse is the response containing the list of images.
type ListImagesResponse struct {
	Images []Image `json:"images,omitempty" cbor:"1,keyasint,omitempty"`
	Error  string  `json:"error,omitempty" cbor:"2,keyasint,omitempty"`
}

// DeleteImageResponse is the response to a DeleteImageRequest.
type DeleteImageResponse struct {
	Error string `json:"error,omitempty" cbor:"1,keyasint,omitempty"` // Empty if successful
}

// SetImagePinRequest pins or unpins an on-disk image. A pinned image is
// skipped by image retention (the .pinned marker). ImageID is a tag or digest,
// the same identity DeleteImageRequest accepts.
type SetImagePinRequest struct {
	ImageID string `json:"imageId" cbor:"1,keyasint,omitempty"`
	Pinned  bool   `json:"pinned" cbor:"2,keyasint"`
}

// SetImagePinResponse is the response to a SetImagePinRequest.
type SetImagePinResponse struct {
	Error string `json:"error,omitempty" cbor:"1,keyasint,omitempty"` // Empty if successful
}

// ImageManagementMessage is an envelope for all image-related p2p communication.
type ImageManagementMessage struct {
	// Requests - one of these should be set
	ListRequest   *ListImagesRequest  `json:"listRequest,omitempty" cbor:"1,keyasint,omitempty"`
	DeleteRequest *DeleteImageRequest `json:"deleteRequest,omitempty" cbor:"2,keyasint,omitempty"`
	PinRequest    *SetImagePinRequest `json:"pinRequest,omitempty" cbor:"5,keyasint,omitempty"`

	// Responses - one of these will be set
	ListResponse   *ListImagesResponse  `json:"listResponse,omitempty" cbor:"3,keyasint,omitempty"`
	DeleteResponse *DeleteImageResponse `json:"deleteResponse,omitempty" cbor:"4,keyasint,omitempty"`
	PinResponse    *SetImagePinResponse `json:"pinResponse,omitempty" cbor:"6,keyasint,omitempty"`
}
