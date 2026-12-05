// Copyright 2026 Francisco Souza. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package fakestorage

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// These tests drive the XML multipart API with plain HTTP requests, the way
// a V4 signed-URL client or a raw XML API client sends them.

const s3Namespace = "http://s3.amazonaws.com/doc/2006-03-01/"

type mpuTestResponse struct {
	status int
	header http.Header
	body   []byte
}

func mpuDo(t *testing.T, server *Server, method, path string, body []byte, header map[string]string) mpuTestResponse {
	t.Helper()
	req, err := http.NewRequest(method, "https://storage.googleapis.com"+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := server.HTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return mpuTestResponse{status: resp.StatusCode, header: resp.Header, body: data}
}

func mpuInitiate(t *testing.T, server *Server, bucket, object string, header map[string]string) string {
	t.Helper()
	resp := mpuDo(t, server, http.MethodPost, "/"+bucket+"/"+object+"?uploads", nil, header)
	if resp.status != http.StatusOK {
		t.Fatalf("initiate: got status %d: %s", resp.status, resp.body)
	}
	var result struct {
		XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
		UploadID string   `xml:"UploadId"`
	}
	if err := xml.Unmarshal(resp.body, &result); err != nil {
		t.Fatal(err)
	}
	if result.XMLName.Space != s3Namespace {
		t.Errorf("initiate: wrong namespace %q", result.XMLName.Space)
	}
	return result.UploadID
}

// mpuPutPart uploads a part with no Date header and returns its ETag.
func mpuPutPart(t *testing.T, server *Server, bucket, object, uploadID string, partNumber int, content []byte) string {
	t.Helper()
	path := fmt.Sprintf("/%s/%s?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=fake&partNumber=%d&uploadId=%s", bucket, object, partNumber, uploadID)
	resp := mpuDo(t, server, http.MethodPut, path, content, nil)
	if resp.status != http.StatusOK {
		t.Fatalf("upload part %d: got status %d: %s", partNumber, resp.status, resp.body)
	}
	return resp.header.Get("ETag")
}

func mpuCompleteBody(etags ...string) []byte {
	var b strings.Builder
	b.WriteString("<CompleteMultipartUpload>")
	for i, etag := range etags {
		fmt.Fprintf(&b, "<Part><PartNumber>%d</PartNumber><ETag>%s</ETag></Part>", i+1, etag)
	}
	b.WriteString("</CompleteMultipartUpload>")
	return []byte(b.String())
}

func mpuErrorCode(t *testing.T, resp mpuTestResponse) string {
	t.Helper()
	var e xmlErrorResponse
	if err := xml.Unmarshal(resp.body, &e); err != nil {
		t.Fatalf("error body is not an XML API error: %v: %s", err, resp.body)
	}
	return e.Code
}

func TestMultipartUploadXMLErrorsAndNamespaces(t *testing.T) {
	server := NewServer([]Object{{ObjectAttrs: ObjectAttrs{BucketName: "bucket", Name: "a/b/object"}, Content: []byte("existing")}})
	defer server.Stop()

	uploadID := mpuInitiate(t, server, "bucket", "a/b/object", nil)
	etag := mpuPutPart(t, server, "bucket", "a/b/object", uploadID, 1, []byte("part"))

	list := mpuDo(t, server, http.MethodGet, "/bucket/a/b/object?uploadId="+uploadID, nil, nil)
	var parts struct {
		XMLName xml.Name `xml:"ListPartsResult"`
	}
	if err := xml.Unmarshal(list.body, &parts); err != nil || parts.XMLName.Space != s3Namespace {
		t.Errorf("list parts: wrong document or namespace: %v: %s", err, list.body)
	}

	complete := mpuDo(t, server, http.MethodPost, "/bucket/a/b/object?uploadId="+uploadID, mpuCompleteBody(etag), nil)
	var result struct {
		XMLName xml.Name `xml:"CompleteMultipartUploadResult"`
	}
	if err := xml.Unmarshal(complete.body, &result); err != nil || result.XMLName.Space != s3Namespace {
		t.Errorf("complete: wrong document or namespace: %v: %s", err, complete.body)
	}

	for _, tc := range []struct {
		method string
		query  string
		body   []byte
	}{
		{http.MethodPut, "partNumber=1&uploadId=unknown", []byte("x")},
		{http.MethodGet, "uploadId=unknown", nil},
		{http.MethodPost, "uploadId=unknown", mpuCompleteBody(etag)},
		{http.MethodDelete, "uploadId=unknown", nil},
	} {
		resp := mpuDo(t, server, tc.method, "/bucket/a/b/object?"+tc.query, tc.body, nil)
		if resp.status != http.StatusNotFound {
			t.Errorf("%s %s: got status %d, want 404", tc.method, tc.query, resp.status)
		}
		if code := mpuErrorCode(t, resp); code != "NoSuchUpload" {
			t.Errorf("%s %s: got error code %q, want NoSuchUpload", tc.method, tc.query, code)
		}
	}
}

func TestUploadObjectPartWithoutDateHeader(t *testing.T) {
	server := NewServer([]Object{{ObjectAttrs: ObjectAttrs{BucketName: "bucket", Name: "seed"}}})
	defer server.Stop()

	uploadID := mpuInitiate(t, server, "bucket", "a/b/object", nil)
	// Browsers and most HTTP clients never send Date; signed URLs carry X-Goog-Date instead.
	if etag := mpuPutPart(t, server, "bucket", "a/b/object", uploadID, 1, []byte("part")); etag == "" {
		t.Error("upload part: no ETag in response")
	}
}

func TestMultipartUploadConcurrentParts(t *testing.T) {
	server := NewServer([]Object{{ObjectAttrs: ObjectAttrs{BucketName: "bucket", Name: "seed"}}})
	defer server.Stop()

	uploadID := mpuInitiate(t, server, "bucket", "a/b/object", nil)
	const parts = 32
	var wg sync.WaitGroup
	for i := 1; i <= parts; i++ {
		wg.Add(1)
		go func(partNumber int) {
			defer wg.Done()
			path := fmt.Sprintf("/bucket/a/b/object?partNumber=%d&uploadId=%s", partNumber, uploadID)
			mpuDo(t, server, http.MethodPut, path, []byte("part"), nil)
		}(i)
	}
	// Listing while parts arrive must not race with them.
	for range 4 {
		mpuDo(t, server, http.MethodGet, "/bucket/a/b/object?uploadId="+uploadID, nil, nil)
	}
	wg.Wait()

	list := mpuDo(t, server, http.MethodGet, "/bucket/a/b/object?uploadId="+uploadID, nil, nil)
	if got := strings.Count(string(list.body), "<Part>"); got != parts {
		t.Errorf("got %d parts listed, want %d", got, parts)
	}
}

func TestMultipartUploadIDIsBoundToItsObject(t *testing.T) {
	server := NewServer([]Object{{ObjectAttrs: ObjectAttrs{BucketName: "bucket", Name: "a/b/other"}, Content: []byte("other")}})
	defer server.Stop()

	uploadID := mpuInitiate(t, server, "bucket", "a/b/object", nil)
	etag := mpuPutPart(t, server, "bucket", "a/b/object", uploadID, 1, []byte("part"))

	for _, tc := range []struct {
		method string
		query  string
		body   []byte
	}{
		{http.MethodPut, "partNumber=2&uploadId=" + uploadID, []byte("x")},
		{http.MethodGet, "uploadId=" + uploadID, nil},
		{http.MethodPost, "uploadId=" + uploadID, mpuCompleteBody(etag)},
		{http.MethodDelete, "uploadId=" + uploadID, nil},
	} {
		resp := mpuDo(t, server, tc.method, "/bucket/a/b/other?"+tc.query, tc.body, nil)
		if resp.status != http.StatusNotFound || mpuErrorCode(t, resp) != "NoSuchUpload" {
			t.Errorf("%s on another object: got %d %s, want 404 NoSuchUpload", tc.method, resp.status, resp.body)
		}
	}

	obj, err := server.GetObject("bucket", "a/b/other")
	if err != nil || string(obj.Content) != "other" {
		t.Errorf("the other object changed: %v %q", err, obj.Content)
	}
	// The upload itself is untouched.
	list := mpuDo(t, server, http.MethodGet, "/bucket/a/b/object?uploadId="+uploadID, nil, nil)
	if list.status != http.StatusOK || strings.Count(string(list.body), "<Part>") != 1 {
		t.Errorf("upload changed: %d %s", list.status, list.body)
	}
}

func TestCompleteMultipartUploadRefusalKeepsUpload(t *testing.T) {
	server := NewServer([]Object{{ObjectAttrs: ObjectAttrs{BucketName: "bucket", Name: "seed"}}})
	defer server.Stop()

	uploadID := mpuInitiate(t, server, "bucket", "a/b/object", nil)
	staleETag := mpuPutPart(t, server, "bucket", "a/b/object", uploadID, 1, []byte("first"))
	currentETag := mpuPutPart(t, server, "bucket", "a/b/object", uploadID, 1, []byte("second"))
	if staleETag == currentETag {
		t.Fatal("re-staging a part with other bytes kept its ETag")
	}

	path := "/bucket/a/b/object?uploadId=" + uploadID
	resp := mpuDo(t, server, http.MethodPost, path, mpuCompleteBody(staleETag), nil)
	if resp.status != http.StatusBadRequest || mpuErrorCode(t, resp) != "InvalidPart" {
		t.Fatalf("complete with a stale ETag: got %d %s, want 400 InvalidPart", resp.status, resp.body)
	}
	if _, err := server.GetObject("bucket", "a/b/object"); err == nil {
		t.Error("a refused completion created the object")
	}

	resp = mpuDo(t, server, http.MethodPost, path, mpuCompleteBody(currentETag), nil)
	if resp.status != http.StatusOK {
		t.Fatalf("complete after a refusal: got %d %s", resp.status, resp.body)
	}
	obj, err := server.GetObject("bucket", "a/b/object")
	if err != nil || string(obj.Content) != "second" {
		t.Errorf("committed object: %v %q, want %q", err, obj.Content, "second")
	}

	resp = mpuDo(t, server, http.MethodPost, path, mpuCompleteBody(currentETag), nil)
	if resp.status != http.StatusNotFound {
		t.Errorf("second completion: got %d, want 404", resp.status)
	}
}

func TestCompleteMultipartUploadCreatesNewGeneration(t *testing.T) {
	server := NewServer(nil)
	defer server.Stop()
	server.CreateBucketWithOpts(CreateBucketOpts{Name: "bucket", VersioningEnabled: true})
	server.CreateObject(Object{ObjectAttrs: ObjectAttrs{BucketName: "bucket", Name: "a/b/object", ContentType: "text/plain"}, Content: []byte("old")})
	old, err := server.GetObject("bucket", "a/b/object")
	if err != nil {
		t.Fatal(err)
	}

	generations := map[int64]string{old.Generation: "old"}
	for _, content := range []string{"new-1", "new-2"} {
		uploadID := mpuInitiate(t, server, "bucket", "a/b/object", map[string]string{"Content-Type": "video/mp4"})
		etag := mpuPutPart(t, server, "bucket", "a/b/object", uploadID, 1, []byte(content))
		resp := mpuDo(t, server, http.MethodPost, "/bucket/a/b/object?uploadId="+uploadID, mpuCompleteBody(etag), nil)
		if resp.status != http.StatusOK {
			t.Fatalf("complete: got %d %s", resp.status, resp.body)
		}
		live, err := server.GetObject("bucket", "a/b/object")
		if err != nil {
			t.Fatal(err)
		}
		if got := resp.header.Get("X-Goog-Generation"); got != fmt.Sprint(live.Generation) {
			t.Errorf("x-goog-generation %q, want the live generation %d", got, live.Generation)
		}
		if _, seen := generations[live.Generation]; seen {
			t.Errorf("completion reused generation %d", live.Generation)
		}
		generations[live.Generation] = content
		if live.ContentType != "video/mp4" {
			t.Errorf("content type %q, want the one given at initiation", live.ContentType)
		}
		if live.Crc32c == "" {
			t.Error("completed object has no CRC32C")
		}
	}

	for generation, content := range generations {
		obj, err := server.GetObjectWithGeneration("bucket", "a/b/object", generation)
		if err != nil || string(obj.Content) != content {
			t.Errorf("generation %d: %v %q, want %q", generation, err, obj.Content, content)
		}
	}
}

func TestListObjectPartsPagesThroughEveryPart(t *testing.T) {
	server := NewServer([]Object{{ObjectAttrs: ObjectAttrs{BucketName: "bucket", Name: "seed"}}})
	defer server.Stop()

	uploadID := mpuInitiate(t, server, "bucket", "a/b/object", nil)
	for _, partNumber := range []int{5, 1, 3, 2, 4} {
		mpuPutPart(t, server, "bucket", "a/b/object", uploadID, partNumber, []byte("part"))
	}

	var listed []int
	marker := ""
	for page := 0; page < 10; page++ {
		path := "/bucket/a/b/object?max-parts=2&uploadId=" + uploadID
		if marker != "" {
			path += "&part-number-marker=" + marker
		}
		resp := mpuDo(t, server, http.MethodGet, path, nil, nil)
		var result struct {
			IsTruncated          bool   `xml:"IsTruncated"`
			NextPartNumberMarker string `xml:"NextPartNumberMarker"`
			Parts                []struct {
				PartNumber int `xml:"PartNumber"`
			} `xml:"Part"`
		}
		if err := xml.Unmarshal(resp.body, &result); err != nil {
			t.Fatal(err)
		}
		for _, part := range result.Parts {
			listed = append(listed, part.PartNumber)
		}
		if !result.IsTruncated {
			if result.NextPartNumberMarker != "" {
				t.Errorf("last page names NextPartNumberMarker %q", result.NextPartNumberMarker)
			}
			break
		}
		marker = result.NextPartNumberMarker
	}
	if fmt.Sprint(listed) != "[1 2 3 4 5]" {
		t.Errorf("paging listed parts %v, want [1 2 3 4 5]", listed)
	}
}

func TestUploadObjectPartETagIsQuotedHexMD5(t *testing.T) {
	server := NewServer([]Object{{ObjectAttrs: ObjectAttrs{BucketName: "bucket", Name: "seed"}}})
	defer server.Stop()

	uploadID := mpuInitiate(t, server, "bucket", "a/b/object", nil)
	etag := mpuPutPart(t, server, "bucket", "a/b/object", uploadID, 1, []byte("part"))
	// md5("part")
	if want := `"f4c9385f1902f7334b00b9b4ecd164de"`; etag != want {
		t.Errorf("ETag %s, want %s", etag, want)
	}
	list := mpuDo(t, server, http.MethodGet, "/bucket/a/b/object?uploadId="+uploadID, nil, nil)
	var result struct {
		Parts []struct {
			ETag string `xml:"ETag"`
		} `xml:"Part"`
	}
	if err := xml.Unmarshal(list.body, &result); err != nil || len(result.Parts) != 1 || result.Parts[0].ETag != etag {
		t.Errorf("listed ETag %+v (%v), want %s", result.Parts, err, etag)
	}
}

func TestInitiateMultipartUploadUnknownBucket(t *testing.T) {
	server := NewServer(nil)
	defer server.Stop()

	resp := mpuDo(t, server, http.MethodPost, "/no-bucket/object?uploads", nil, nil)
	if resp.status != http.StatusNotFound || mpuErrorCode(t, resp) != "NoSuchBucket" {
		t.Errorf("got %d %s, want 404 NoSuchBucket", resp.status, resp.body)
	}
}
