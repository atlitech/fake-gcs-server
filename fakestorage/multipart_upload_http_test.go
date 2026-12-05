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
	"testing"
)

// These tests drive the XML multipart API with plain HTTP requests, the way
// a V4 signed-URL client or a raw XML API client sends them.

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

func TestUploadObjectPartWithoutDateHeader(t *testing.T) {
	server := NewServer([]Object{{ObjectAttrs: ObjectAttrs{BucketName: "bucket", Name: "seed"}}})
	defer server.Stop()

	uploadID := mpuInitiate(t, server, "bucket", "a/b/object", nil)
	// Browsers and most HTTP clients never send Date; signed URLs carry X-Goog-Date instead.
	if etag := mpuPutPart(t, server, "bucket", "a/b/object", uploadID, 1, []byte("part")); etag == "" {
		t.Error("upload part: no ETag in response")
	}
}
