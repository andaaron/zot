package api_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strconv"
	"testing"

	godigest "github.com/opencontainers/go-digest"
	. "github.com/smartystreets/goconvey/convey"
	"gopkg.in/resty.v1"

	test "zotregistry.dev/zot/v2/pkg/test/common"
)

func TestRepoByteQuotaChargesChunkedUploads(t *testing.T) {
	Convey("Given a repository limited to 100 bytes", t, func() {
		baseURL, stop := startByteQuotaServer(t, 100)
		defer stop()

		parked := bytes.Repeat([]byte("p"), 60)
		loc := startByteQuotaUpload(t, baseURL, "chunked")
		resp, err := resty.R().SetHeader("Content-Type", "application/octet-stream").
			SetHeader("Content-Length", strconv.Itoa(len(parked))).
			SetHeader("Content-Range", "0-59").SetBody(parked).Patch(loc)
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusAccepted)

		Convey("A later chunk that would pass the limit is rejected and not stored", func() {
			extra := bytes.Repeat([]byte("x"), 50)
			resp, err := resty.R().SetHeader("Content-Type", "application/octet-stream").
				SetHeader("Content-Length", strconv.Itoa(len(extra))).
				SetHeader("Content-Range", "60-109").SetBody(extra).Patch(loc)
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusRequestEntityTooLarge)
			So(string(resp.Body()), ShouldContainSubstring, `"current":"60"`)
			So(string(resp.Body()), ShouldContainSubstring, `"projected":"110"`)

			got, err := resty.R().Get(loc)
			So(err, ShouldBeNil)
			So(got.StatusCode(), ShouldEqual, http.StatusNoContent)
			So(got.Header().Get("Range"), ShouldEqual, "0-59")
		})

		Convey("A monolithic blob uses the same sum", func() {
			tooBig := bytes.Repeat([]byte("a"), 50)
			resp, err := resty.R().SetQueryParam("digest", godigest.FromBytes(tooBig).String()).
				SetHeader("Content-Type", "application/octet-stream").SetBody(tooBig).
				Post(baseURL + "/v2/chunked/blobs/uploads/")
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusRequestEntityTooLarge)

			fits := bytes.Repeat([]byte("b"), 40)
			resp, err = resty.R().SetQueryParam("digest", godigest.FromBytes(fits).String()).
				SetHeader("Content-Type", "application/octet-stream").SetBody(fits).
				Post(baseURL + "/v2/chunked/blobs/uploads/")
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusCreated)
		})

		Convey("Finishing with an empty body charges the stored session once", func() {
			resp, err := resty.R().
				SetQueryParam("digest", godigest.FromBytes(parked).String()).
				SetHeader("Content-Type", "application/octet-stream").
				SetHeader("Content-Length", "0").
				Put(loc)
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusCreated)
		})

		Convey("A finish without a length is checked at the stored size", func() {
			extra := bytes.Repeat([]byte("s"), 50)
			whole := append(bytes.Clone(parked), extra...)
			request, err := http.NewRequestWithContext(context.Background(), http.MethodPut,
				loc+"?digest="+godigest.FromBytes(whole).String(), bytes.NewReader(extra))
			So(err, ShouldBeNil)
			request.ContentLength = -1
			request.Header.Del("Content-Length")

			streamResp, err := http.DefaultClient.Do(request)
			So(err, ShouldBeNil)
			defer streamResp.Body.Close()
			body, err := io.ReadAll(streamResp.Body)
			So(err, ShouldBeNil)
			So(streamResp.StatusCode, ShouldEqual, http.StatusRequestEntityTooLarge)
			So(string(body), ShouldContainSubstring, `"projected":"110"`)

			got, err := resty.R().Get(loc)
			So(err, ShouldBeNil)
			So(got.StatusCode(), ShouldEqual, http.StatusNotFound)
		})

		Convey("Finishing the session does not charge its bytes twice", func() {
			last := bytes.Repeat([]byte("l"), 30)
			whole := append(bytes.Clone(parked), last...)
			resp, err := resty.R().
				SetQueryParam("digest", godigest.FromBytes(whole).String()).
				SetHeader("Content-Type", "application/octet-stream").
				SetHeader("Content-Length", strconv.Itoa(len(last))).
				SetHeader("Content-Range", "60-89").SetBody(last).Put(loc)
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusCreated)
		})

		Convey("Deleting the session releases its bytes", func() {
			resp, err := resty.R().Delete(loc)
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusNoContent)

			blob := bytes.Repeat([]byte("c"), 90)
			resp, err = resty.R().SetQueryParam("digest", godigest.FromBytes(blob).String()).
				SetHeader("Content-Type", "application/octet-stream").SetBody(blob).
				Post(baseURL + "/v2/chunked/blobs/uploads/")
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusCreated)
		})

		Convey("A patch with no content length is rejected", func() {
			request, err := http.NewRequestWithContext(context.Background(), http.MethodPatch, loc,
				bytes.NewReader(bytes.Repeat([]byte("s"), 8)))
			So(err, ShouldBeNil)
			request.ContentLength = -1
			request.Header.Del("Content-Length")

			streamResp, err := http.DefaultClient.Do(request)
			So(err, ShouldBeNil)
			defer streamResp.Body.Close()
			body, err := io.ReadAll(streamResp.Body)
			So(err, ShouldBeNil)
			So(streamResp.StatusCode, ShouldEqual, http.StatusBadRequest)
			So(string(body), ShouldContainSubstring, "Content-Length")

			got, err := resty.R().Get(loc)
			So(err, ShouldBeNil)
			So(got.Header().Get("Range"), ShouldEqual, "0-59")
		})
	})
}

func TestRepoByteQuotaSumsTwoUploadSessions(t *testing.T) {
	Convey("Given two upload sessions in one repository", t, func() {
		baseURL, stop := startByteQuotaServer(t, 100)
		defer stop()

		first := startByteQuotaUpload(t, baseURL, "two")
		second := startByteQuotaUpload(t, baseURL, "two")
		part := bytes.Repeat([]byte("a"), 40)

		for _, loc := range []string{first, second} {
			resp, err := resty.R().SetHeader("Content-Type", "application/octet-stream").
				SetHeader("Content-Length", strconv.Itoa(len(part))).
				SetHeader("Content-Range", "0-39").SetBody(part).Patch(loc)
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusAccepted)
		}

		extra := bytes.Repeat([]byte("b"), 30)
		resp, err := resty.R().SetHeader("Content-Type", "application/octet-stream").
			SetHeader("Content-Length", strconv.Itoa(len(extra))).
			SetHeader("Content-Range", "40-69").SetBody(extra).Patch(first)
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusRequestEntityTooLarge)

		got, err := resty.R().Get(first)
		So(err, ShouldBeNil)
		So(got.Header().Get("Range"), ShouldEqual, "0-39")
	})
}

func startByteQuotaUpload(t *testing.T, baseURL, repo string) string {
	t.Helper()

	resp, err := resty.R().Post(baseURL + "/v2/" + repo + "/blobs/uploads/")
	if err != nil {
		t.Fatal(err)
	}

	if resp.StatusCode() != http.StatusAccepted {
		t.Fatalf("unexpected status %d starting an upload", resp.StatusCode())
	}

	return test.Location(baseURL, resp)
}
