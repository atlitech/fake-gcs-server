package fakestorage

import (
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fsouza/fake-gcs-server/internal/backend"
	"github.com/gorilla/mux"
)

// Part size validation constants according to GCS documentation
const (
	minAllowedPartSize   = 5 * 1024 * 1024        // 5 MiB minimum (except last part)
	maxAllowedPartSize   = 5 * 1024 * 1024 * 1024 // 5 GiB maximum
	minAllowedPartNumber = 1
	maxAllowedPartNumber = 10000

	// List object parts pagination constants
	defaultMaxParts = 1000
	maxMaxParts     = 1000

	// List multipart uploads pagination constants
	defaultMaxUploads = 1000
	maxMaxUploads     = 1000
)

type objectPart struct {
	PartNumber   int
	LastModified time.Time
	Etag         string
	Size         int64
	Content      []byte
	CRC32C       uint32
}

type multipartUpload struct {
	ObjectAttrs
	initiated time.Time

	// mu guards parts and done. Completion holds it while it builds the
	// object, so a part cannot change under it.
	mu    sync.Mutex
	parts map[int]objectPart
	// done is set once the upload is completed or aborted.
	done bool
}

// lockMultipartUpload returns the upload with its lock held, or nil when no
// such upload is in progress for that object. An upload ID is only valid on
// the object it was initiated for.
func (s *Server) lockMultipartUpload(uploadID, bucketName, objectName string) *multipartUpload {
	val, ok := s.mpus.Load(uploadID)
	if !ok {
		return nil
	}
	mpu := val.(*multipartUpload)
	if mpu.BucketName != bucketName || mpu.Name != objectName {
		return nil
	}
	mpu.mu.Lock()
	if mpu.done {
		mpu.mu.Unlock()
		return nil
	}
	return mpu
}

func noSuchUpload() xmlResponse {
	return xmlResponse{
		status:       http.StatusNotFound,
		errorCode:    "NoSuchUpload",
		errorMessage: "The requested upload was not found.",
	}
}

type initiateMultipartUploadResult struct {
	XMLName  xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ InitiateMultipartUploadResult"`
	Bucket   string   `xml:"Bucket"`
	Key      string   `xml:"Key"`
	UploadID string   `xml:"UploadId"`
}

func (s *Server) initiateMultipartUpload(r *http.Request) xmlResponse {
	vars := unescapeMuxVars(mux.Vars(r))
	bucketName := vars["bucketName"]
	objectName := vars["objectName"]
	uploadID, err := generateUploadID()
	if err != nil {
		return xmlResponse{errorMessage: err.Error()}
	}

	metadata := make(map[string]string)
	for key, value := range r.Header {
		if !strings.HasPrefix(key, "X-Goog-Meta-") {
			continue
		}
		metakey := strings.TrimPrefix(key, "X-Goog-Meta-")
		if len(r.Header[key]) != 1 {
			return xmlResponse{
				status:       http.StatusBadRequest,
				errorCode:    "InvalidArgument",
				errorMessage: fmt.Sprintf("unexpected number of metadata values for key: %s", metakey),
			}
		}
		metadata[metakey] = value[0]
	}

	// The initiation fixes the completed object's metadata; parts carry none.
	contentType := r.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	s.mpus.Store(uploadID, &multipartUpload{
		ObjectAttrs: ObjectAttrs{
			BucketName:         bucketName,
			Name:               objectName,
			ContentType:        contentType,
			ContentEncoding:    r.Header.Get("Content-Encoding"),
			ContentDisposition: r.Header.Get("Content-Disposition"),
			ContentLanguage:    r.Header.Get("Content-Language"),
			CacheControl:       r.Header.Get("Cache-Control"),
			Metadata:           metadata,
		},
		parts:     make(map[int]objectPart),
		initiated: time.Now(),
	})
	respBody := initiateMultipartUploadResult{
		Bucket:   bucketName,
		Key:      objectName,
		UploadID: uploadID,
	}
	return xmlResponse{
		status: http.StatusOK,
		data:   respBody,
	}
}

func formatCRC32C(crc32c uint32) string {
	crc32Bytes := make([]byte, 4)
	binary.BigEndian.PutUint32(crc32Bytes, crc32c)
	crc32Str := base64.StdEncoding.EncodeToString(crc32Bytes)

	return crc32Str
}

func validateUploadObjectPartHashes(r *http.Request, crc32c string, md5 string) *xmlResponse {
	if r.Header.Get("Content-MD5") != "" && r.Header.Get("Content-MD5") != md5 {
		return &xmlResponse{
			status:    http.StatusBadRequest,
			errorCode: "BadDigest",
		}
	}
	hashes := r.Header["X-Goog-Hash"]
	for _, hash := range hashes {
		if !strings.HasPrefix(hash, "md5=") && !strings.HasPrefix(hash, "crc32c=") {
			return &xmlResponse{
				status:    http.StatusBadRequest,
				errorCode: "InvalidDigest",
			}
		}
		if strings.HasPrefix(hash, "md5=") && strings.TrimPrefix(hash, "md5=") == md5 {
			continue
		}
		if strings.HasPrefix(hash, "crc32c=") && strings.TrimPrefix(hash, "crc32c=") == crc32c {
			continue
		}
		return &xmlResponse{
			status:    http.StatusBadRequest,
			errorCode: "BadDigest",
		}
	}

	return nil
}

func validateUploadObjectPart(r *http.Request, partNumber int, partSize int64) *xmlResponse {
	// Validate part number range
	if partNumber < minAllowedPartNumber || partNumber > maxAllowedPartNumber {
		return &xmlResponse{
			status:    http.StatusBadRequest,
			errorCode: "InvalidPartNumber",
		}
	}

	// Validate maximum part size
	if partSize > maxAllowedPartSize {
		return &xmlResponse{
			status:    http.StatusBadRequest,
			errorCode: "EntityTooLarge",
		}
	}

	// Validate Content-Length header if provided
	if contentLengthHeader := r.Header.Get("Content-Length"); contentLengthHeader != "" {
		contentLength, err := strconv.ParseInt(contentLengthHeader, 10, 64)
		if err != nil {
			return &xmlResponse{
				status:    http.StatusBadRequest,
				errorCode: "InvalidHeader",
			}
		}

		// Content-Length should match the actual part size
		if contentLength != partSize {
			return &xmlResponse{
				status:    http.StatusBadRequest,
				errorCode: "ContentLengthMismatch",
			}
		}

		// Apply the same size limits to Content-Length
		if contentLength > maxAllowedPartSize {
			return &xmlResponse{
				status:    http.StatusBadRequest,
				errorCode: "EntityTooLarge",
			}
		}
	}

	// For upload, we don't enforce minimum part size since we don't know if it's the last part yet
	// The minimum size validation will be done during complete multipart upload

	return nil
}

func (s *Server) uploadObjectPart(r *http.Request) xmlResponse {
	vars := unescapeMuxVars(mux.Vars(r))
	uploadID := vars["uploadId"]
	partNumber, err := strconv.Atoi(vars["partNumber"])
	if err != nil {
		return xmlResponse{
			status:       http.StatusBadRequest,
			errorCode:    "InvalidArgument",
			errorMessage: fmt.Sprintf("bad partNumber: %q", vars["partNumber"]),
		}
	}

	// Calculate hashes.
	md5Writer := md5.New()
	crcWriter := crc32.New(crc32.MakeTable(crc32.Castagnoli))
	wrappedReader := io.TeeReader(r.Body, io.MultiWriter(md5Writer, crcWriter))
	partBody, err := io.ReadAll(wrappedReader)
	if err != nil {
		return xmlResponse{
			status:       http.StatusInternalServerError,
			errorMessage: fmt.Sprintf("failed to read request body: %s", err),
		}
	}

	// Validate the part number, Content-Length, and part sizes.
	partSize := int64(len(partBody))
	if validationResp := validateUploadObjectPart(r, partNumber, partSize); validationResp != nil {
		return *validationResp
	}

	partMD5 := md5Writer.Sum(nil)
	partMD5Str := base64.StdEncoding.EncodeToString(partMD5[:])
	etag := fmt.Sprintf("\"%s\"", partMD5Str)
	crc32c := crcWriter.Sum32()
	crc32Str := formatCRC32C(crc32c)

	hashResp := validateUploadObjectPartHashes(r, crc32Str, partMD5Str)
	if hashResp != nil {
		return *hashResp
	}

	part := objectPart{
		PartNumber:   partNumber,
		Content:      partBody,
		Etag:         etag,
		Size:         partSize,
		CRC32C:       crc32c,
		LastModified: time.Now(),
	}
	mpu := s.lockMultipartUpload(uploadID, vars["bucketName"], vars["objectName"])
	if mpu == nil {
		return noSuchUpload()
	}
	mpu.parts[partNumber] = part
	mpu.mu.Unlock()

	return xmlResponse{
		status: http.StatusOK,
		header: http.Header{
			"ETag": []string{etag},
			"X-Goog-Hash": []string{
				fmt.Sprintf("md5=%s", partMD5Str),
				fmt.Sprintf("crc32c=%s", crc32Str)},
		},
		// Upload Object Part does not include a response body.
		data: nil,
	}
}

func validateCompletePartSizeAndNum(partSize int64, partNumber int, isLastPart bool) *xmlResponse {
	// Validate part number range
	if partNumber < minAllowedPartNumber || partNumber > maxAllowedPartNumber {
		return &xmlResponse{
			status:    http.StatusBadRequest,
			errorCode: "InvalidPartNumber",
		}
	}

	// Validate maximum part size
	if partSize > maxAllowedPartSize {
		return &xmlResponse{
			status:    http.StatusBadRequest,
			errorCode: "EntityTooLarge",
		}
	}

	// Validate minimum part size (except for the last part)
	if !isLastPart && partSize < minAllowedPartSize {
		return &xmlResponse{
			status:    http.StatusBadRequest,
			errorCode: "InvalidArgument",
		}
	}

	return nil
}

// validateCompleteMultipartUploadRequest checks a completion request against
// mpu, whose lock the caller holds.
func validateCompleteMultipartUploadRequest(mpu *multipartUpload, r *http.Request) (*completeMultipartUploadRequest, *xmlResponse) {
	request := completeMultipartUploadRequest{}
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, &xmlResponse{
			status:       http.StatusInternalServerError,
			errorMessage: fmt.Sprintf("failed to read request body: %s", err),
		}
	}
	err = xml.Unmarshal(bodyBytes, &request)
	if err != nil {
		return nil, &xmlResponse{
			status:       http.StatusBadRequest,
			errorCode:    "MalformedXML",
			errorMessage: fmt.Sprintf("failed to parse request body: %s", err),
		}
	}

	// Validate that all requested parts exist and ETags match
	if len(request.Parts) == 0 {
		return nil, &xmlResponse{
			status:    http.StatusBadRequest,
			errorCode: "MalformedXML",
		}
	}

	// Fix: Validate part order - parts must be in ascending order
	for i := 1; i < len(request.Parts); i++ {
		if request.Parts[i].PartNumber <= request.Parts[i-1].PartNumber {
			return nil, &xmlResponse{
				status:    http.StatusBadRequest,
				errorCode: "InvalidPartOrder",
			}
		}
	}

	// Find the highest part number to determine which is the last part
	maxPartNumber := 0
	for _, requestedPart := range request.Parts {
		if requestedPart.PartNumber > maxPartNumber {
			maxPartNumber = requestedPart.PartNumber
		}
	}

	// Validate each requested part
	for _, requestedPart := range request.Parts {
		storedPart, exists := mpu.parts[requestedPart.PartNumber]
		if !exists {
			return nil, &xmlResponse{
				status:    http.StatusBadRequest,
				errorCode: "InvalidPart",
			}
		}

		// Validate ETag matches (if not wildcard "*")
		if requestedPart.Etag != "*" && requestedPart.Etag != storedPart.Etag {
			return nil, &xmlResponse{
				status:    http.StatusBadRequest,
				errorCode: "InvalidPart",
			}
		}

		isLastPart := requestedPart.PartNumber == maxPartNumber
		if sizeValidationResp := validateCompletePartSizeAndNum(storedPart.Size, requestedPart.PartNumber, isLastPart); sizeValidationResp != nil {
			return nil, sizeValidationResp
		}
	}
	return &request, nil
}

type completeMultipartUploadPart struct {
	PartNumber int    `xml:"PartNumber"`
	Etag       string `xml:"ETag"`
}

type completeMultipartUploadRequest struct {
	XMLName xml.Name                      `xml:"CompleteMultipartUpload"`
	Parts   []completeMultipartUploadPart `xml:"Part"`
}

type completeMultipartUploadResult struct {
	XMLName  xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ CompleteMultipartUploadResult"`
	Location string   `xml:"Location"`
	Bucket   string   `xml:"Bucket"`
	Key      string   `xml:"Key"`
	ETag     string   `xml:"ETag"`
}

// calculateMultipartETag calculates the ETag of a completed multipart upload:
// a hash over the parts' ETags followed by the part count, the shape Cloud
// Storage documents for these objects. It is not the MD5 of the content.
func calculateMultipartETag(parts []objectPart, partNumbers []int) string {
	// Create a hash of all the part ETags concatenated in order
	hasher := md5.New()
	// TODO: Use a dictionary to be more efficient. Map the part number to the trimmed etag.
	for _, partNum := range partNumbers {
		for _, part := range parts {
			if part.PartNumber == partNum {
				// Remove quotes from ETag before hashing
				etag := strings.Trim(part.Etag, "\"")
				hasher.Write([]byte(etag))
				break
			}
		}
	}
	hash := hex.EncodeToString(hasher.Sum(nil))
	return fmt.Sprintf("\"%s-%d\"", hash, len(partNumbers))
}

// assembleFinalObject creates the final object by concatenating all parts
func (s *Server) assembleFinalObject(mpu *multipartUpload, partNumbers []int) (*Object, error) {
	var finalContent bytes.Buffer
	var totalSize int64
	var combinedCRC32C uint32

	// Sort parts by part number to ensure correct order
	partNumToPart := make(map[int]objectPart)
	for _, part := range mpu.parts {
		partNumToPart[part.PartNumber] = part
	}
	var orderedParts []objectPart
	for _, partNum := range partNumbers {
		orderedParts = append(orderedParts, partNumToPart[partNum])
	}

	// Concatenate all parts
	// TODO: Concatenate the crcs without re-reading each part.
	crcTable := crc32.MakeTable(crc32.Castagnoli)
	for i, part := range orderedParts {
		finalContent.Write(part.Content)
		totalSize += part.Size

		// For CRC32C, we need to combine the checksums properly
		if i == 0 {
			combinedCRC32C = part.CRC32C
		} else {
			// This is a simplified combination - in reality, CRC32C combination
			// requires more complex logic, but for a fake server this is acceptable
			combinedCRC32C = crc32.Update(combinedCRC32C, crcTable, part.Content)
		}
	}

	// Calculate the final ETag
	finalETag := calculateMultipartETag(orderedParts, partNumbers)

	// Create the final object. Generation stays zero so the backend assigns
	// a new one, as for any other write. Cloud Storage gives these objects no
	// MD5 hash; the backends compute one for every object, this one included.
	now := time.Now()
	attrs := mpu.ObjectAttrs
	attrs.Size = totalSize
	attrs.StorageClass = "STANDARD"
	attrs.Crc32c = formatCRC32C(combinedCRC32C)
	attrs.Etag = finalETag
	attrs.Created = now
	attrs.Updated = now
	finalObject := &Object{
		ObjectAttrs: attrs,
		Content:     finalContent.Bytes(),
	}

	return finalObject, nil
}

func (s *Server) completeMultipartUpload(r *http.Request) xmlResponse {
	vars := unescapeMuxVars(mux.Vars(r))
	bucketName := vars["bucketName"]
	objectName := vars["objectName"]
	uploadID := vars["uploadId"]

	mpu := s.lockMultipartUpload(uploadID, bucketName, objectName)
	if mpu == nil {
		return noSuchUpload()
	}
	defer mpu.mu.Unlock()

	request, xr := validateCompleteMultipartUploadRequest(mpu, r)
	if xr != nil {
		return *xr
	}

	// Extract part numbers in the requested order
	var partNumbers []int
	for _, part := range request.Parts {
		partNumbers = append(partNumbers, part.PartNumber)
	}

	// Assemble the final object from the parts
	finalObject, err := s.assembleFinalObject(mpu, partNumbers)
	if err != nil {
		return xmlResponse{
			status:       http.StatusInternalServerError,
			errorMessage: fmt.Sprintf("failed to assemble final object: %s", err),
		}
	}

	// Store the final object in the backend
	created, err := s.createObject(finalObject.StreamingObject(), backend.NoConditions{})
	if err != nil {
		return xmlResponse{
			status:       http.StatusInternalServerError,
			errorMessage: fmt.Sprintf("failed to create final object: %s", err),
		}
	}
	// Only a successful completion ends the upload; a refused one can be
	// retried with corrected parts.
	mpu.done = true
	mpu.parts = nil
	s.mpus.Delete(uploadID)

	// Create the response
	result := completeMultipartUploadResult{
		Bucket:   mpu.BucketName,
		Key:      mpu.Name,
		Location: fmt.Sprintf("http://%s/%s/%s", r.Host, bucketName, objectName),
		ETag:     finalObject.Etag,
	}

	created.Close()

	// Add the x-goog-hash header as specified in documentation
	headers := http.Header{
		"X-Goog-Hash":           []string{fmt.Sprintf("crc32c=%s", finalObject.Crc32c)},
		"X-Goog-Generation":     []string{strconv.FormatInt(created.Generation, 10)},
		"X-Goog-Metageneration": []string{"1"},
	}

	return xmlResponse{
		status: http.StatusOK,
		header: headers,
		data:   result,
	}
}

func (s *Server) abortMultipartUpload(r *http.Request) xmlResponse {
	vars := unescapeMuxVars(mux.Vars(r))
	uploadID := vars["uploadId"]

	mpu := s.lockMultipartUpload(uploadID, vars["bucketName"], vars["objectName"])
	if mpu == nil {
		return noSuchUpload()
	}
	mpu.done = true
	mpu.parts = nil
	s.mpus.Delete(uploadID)
	mpu.mu.Unlock()
	return xmlResponse{
		status: http.StatusNoContent,
	}
}

type listUpload struct {
	XMLName      xml.Name  `xml:"Upload"`
	Key          string    `xml:"Key"`
	UploadID     string    `xml:"UploadId"`
	StorageClass string    `xml:"StorageClass"`
	Initiated    time.Time `xml:"Initiated"`
}

type listMultipartUploadsResult struct {
	XMLName            xml.Name     `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListMultipartUploadsResult"`
	Bucket             string       `xml:"Bucket"`
	KeyMarker          string       `xml:"KeyMarker"`
	UploadIDMarker     string       `xml:"UploadIdMarker"`
	NextKeyMarker      string       `xml:"NextKeyMarker"`
	NextUploadIDMarker string       `xml:"NextUploadIdMarker"`
	Delimiter          string       `xml:"Delimiter"`
	Prefix             string       `xml:"Prefix"`
	MaxUploads         int          `xml:"MaxUploads"`
	IsTruncated        bool         `xml:"IsTruncated"`
	Uploads            []listUpload `xml:"Upload"`
}

func (s *Server) listMultipartUploads(r *http.Request) xmlResponse {
	vars := unescapeMuxVars(mux.Vars(r))
	bucketName := vars["bucketName"]

	// Parse query parameters
	query := r.URL.Query()

	// Parse max-uploads parameter (default 1000, max 1000)
	maxUploads := defaultMaxUploads
	if maxUploadsStr := query.Get("max-uploads"); maxUploadsStr != "" {
		if parsed, err := strconv.Atoi(maxUploadsStr); err == nil {
			if parsed > 0 && parsed <= maxMaxUploads {
				maxUploads = parsed
			}
		}
	}

	// Parse other query parameters
	keyMarker := query.Get("key-marker")
	uploadIDMarker := query.Get("upload-id-marker")
	prefix := query.Get("prefix")
	delimiter := query.Get("delimiter")
	encodingType := query.Get("encoding-type")

	// Collect all uploads for this bucket
	type uploadInfo struct {
		uploadID string
		mpu      *multipartUpload
	}

	var allUploads []uploadInfo
	s.mpus.Range(func(key, value any) bool {
		uploadID := key.(string)
		mpu := value.(*multipartUpload)
		// Filter by bucket
		if mpu.BucketName == bucketName {
			allUploads = append(allUploads, uploadInfo{
				uploadID: uploadID,
				mpu:      mpu,
			})
		}
		return true
	})

	// Sort uploads lexicographically by object name, then by upload ID
	sort.Slice(allUploads, func(i, j int) bool {
		if allUploads[i].mpu.Name != allUploads[j].mpu.Name {
			return allUploads[i].mpu.Name < allUploads[j].mpu.Name
		}
		return allUploads[i].uploadID < allUploads[j].uploadID
	})

	// Apply prefix filter
	if prefix != "" {
		var filteredUploads []uploadInfo
		for _, upload := range allUploads {
			if strings.HasPrefix(upload.mpu.Name, prefix) {
				filteredUploads = append(filteredUploads, upload)
			}
		}
		allUploads = filteredUploads
	}

	// Apply marker-based filtering
	if keyMarker != "" {
		var filteredUploads []uploadInfo
		for _, upload := range allUploads {
			objectName := upload.mpu.Name
			uploadID := upload.uploadID

			// Include if object name is lexicographically greater than keyMarker
			if objectName > keyMarker {
				filteredUploads = append(filteredUploads, upload)
			} else if objectName == keyMarker && uploadIDMarker != "" && uploadID > uploadIDMarker {
				// If object name equals keyMarker, check uploadIDMarker
				filteredUploads = append(filteredUploads, upload)
			}
		}
		allUploads = filteredUploads
	}

	var uploads []listUpload
	for i, upload := range allUploads {
		if i >= maxUploads {
			break
		}
		uploads = append(uploads, listUpload{
			Key:          upload.mpu.Name,
			UploadID:     upload.uploadID,
			StorageClass: "STANDARD", // Default storage class
			Initiated:    upload.mpu.initiated,
		})
	}

	// Determine if results are truncated and set next markers
	var isTruncated bool
	var nextKeyMarker, nextUploadIDMarker string

	totalResults := len(uploads)
	if totalResults == maxUploads && len(allUploads) > maxUploads {
		isTruncated = true
		if len(uploads) > 0 {
			lastUpload := uploads[len(uploads)-1]
			nextKeyMarker = lastUpload.Key
			nextUploadIDMarker = lastUpload.UploadID
		}
	}

	// URL encode object names if requested
	if encodingType == "url" {
		for i := range uploads {
			uploads[i].Key = url.QueryEscape(uploads[i].Key)
		}
		if nextKeyMarker != "" {
			nextKeyMarker = url.QueryEscape(nextKeyMarker)
		}
		if prefix != "" {
			prefix = url.QueryEscape(prefix)
		}
		if delimiter != "" {
			delimiter = url.QueryEscape(delimiter)
		}
	}

	result := listMultipartUploadsResult{
		Bucket:             bucketName,
		KeyMarker:          keyMarker,
		UploadIDMarker:     uploadIDMarker,
		NextKeyMarker:      nextKeyMarker,
		NextUploadIDMarker: nextUploadIDMarker,
		Delimiter:          delimiter,
		Prefix:             prefix,
		MaxUploads:         maxUploads,
		IsTruncated:        isTruncated,
		Uploads:            uploads,
	}

	return xmlResponse{
		status: http.StatusOK,
		data:   result,
	}
}

type listObjectPartsPart struct {
	XMLName      xml.Name  `xml:"Part"`
	PartNumber   int       `xml:"PartNumber"`
	LastModified time.Time `xml:"LastModified"`
	ETag         string    `xml:"ETag"`
	Size         int64     `xml:"Size"`
}

type listObjectPartsResult struct {
	XMLName              xml.Name              `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListPartsResult"`
	Bucket               string                `xml:"Bucket"`
	Key                  string                `xml:"Key"`
	UploadID             string                `xml:"UploadId"`
	StorageClass         string                `xml:"StorageClass"`
	PartNumberMarker     int                   `xml:"PartNumberMarker"`
	NextPartNumberMarker int                   `xml:"NextPartNumberMarker"`
	MaxParts             int                   `xml:"MaxParts"`
	IsTruncated          bool                  `xml:"IsTruncated"`
	Parts                []listObjectPartsPart `xml:"Part"`
}

func (s *Server) listObjectParts(r *http.Request) xmlResponse {
	vars := unescapeMuxVars(mux.Vars(r))
	bucketName := vars["bucketName"]
	uploadID := vars["uploadId"]

	mpu := s.lockMultipartUpload(uploadID, bucketName, vars["objectName"])
	if mpu == nil {
		return noSuchUpload()
	}
	defer mpu.mu.Unlock()

	// Parse query parameters
	query := r.URL.Query()

	// Parse max-parts parameter (default 1000, max 1000)
	maxParts := defaultMaxParts
	if maxPartsStr := query.Get("max-parts"); maxPartsStr != "" {
		if parsed, err := strconv.Atoi(maxPartsStr); err == nil {
			if parsed > 0 && parsed <= maxMaxParts {
				maxParts = parsed
			}
		}
	}

	// Parse part-number-marker parameter
	partNumberMarker := 0
	if markerStr := query.Get("part-number-marker"); markerStr != "" {
		if parsed, err := strconv.Atoi(markerStr); err == nil && parsed > 0 {
			partNumberMarker = parsed
		}
	}

	// Convert parts map to sorted slice
	var allParts []objectPart
	for _, part := range mpu.parts {
		allParts = append(allParts, part)
	}

	// Sort parts by part number
	sort.Slice(allParts, func(i, j int) bool {
		return allParts[i].PartNumber < allParts[j].PartNumber
	})

	// Filter parts after the marker
	var filteredParts []objectPart
	for _, part := range allParts {
		if part.PartNumber > partNumberMarker {
			filteredParts = append(filteredParts, part)
		}
	}

	// Apply pagination
	var resultParts []listObjectPartsPart
	isTruncated := false
	nextPartNumberMarker := 0

	for i, part := range filteredParts {
		if i >= maxParts {
			isTruncated = true
			nextPartNumberMarker = part.PartNumber
			break
		}

		resultParts = append(resultParts, listObjectPartsPart{
			PartNumber:   part.PartNumber,
			LastModified: part.LastModified,
			ETag:         part.Etag,
			Size:         part.Size,
		})
	}

	// If we processed all remaining parts and there are more than maxParts total, check if truncated
	if !isTruncated && len(filteredParts) == maxParts && len(filteredParts) < len(allParts) {
		// Find if there are more parts after the last one we included
		if len(resultParts) > 0 {
			lastIncludedPartNumber := resultParts[len(resultParts)-1].PartNumber
			for _, part := range allParts {
				if part.PartNumber > lastIncludedPartNumber {
					isTruncated = true
					nextPartNumberMarker = part.PartNumber
					break
				}
			}
		}
	}

	result := listObjectPartsResult{
		Bucket:               bucketName,
		Key:                  mpu.Name,
		UploadID:             uploadID,
		StorageClass:         "STANDARD", // Default storage class
		PartNumberMarker:     partNumberMarker,
		NextPartNumberMarker: nextPartNumberMarker,
		MaxParts:             maxParts,
		IsTruncated:          isTruncated,
		Parts:                resultParts,
	}

	return xmlResponse{
		status: 200,
		data:   result,
	}
}
