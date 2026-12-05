package imagestore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/distribution/distribution/v3/registry/storage/driver"
	godigest "github.com/opencontainers/go-digest"
	"github.com/stretchr/testify/require"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
)

var errQuotaDriverUnused = errors.New("quota test driver method is unused") //nolint:err113 // test double

type quotaFileDriver struct {
	lists   atomic.Int32
	commits atomic.Int32
}

type quotaFileInfo struct {
	path    string
	size    int64
	modTime time.Time
	dir     bool
}

func (info quotaFileInfo) Path() string       { return info.path }
func (info quotaFileInfo) Size() int64        { return info.size }
func (info quotaFileInfo) ModTime() time.Time { return info.modTime }
func (info quotaFileInfo) IsDir() bool        { return info.dir }

type quotaFileWriter struct {
	file    *os.File
	commits *atomic.Int32
}

func (writer *quotaFileWriter) Write(p []byte) (int, error) { return writer.file.Write(p) }
func (writer *quotaFileWriter) Close() error                { return writer.file.Close() }
func (writer *quotaFileWriter) Cancel(context.Context) error {
	return nil
}
func (writer *quotaFileWriter) Commit(context.Context) error {
	if writer.commits != nil {
		writer.commits.Add(1)
	}

	return nil
}
func (writer *quotaFileWriter) Size() int64 {
	info, err := writer.file.Stat()
	if err != nil {
		return 0
	}

	return info.Size()
}

func (drv *quotaFileDriver) Name() string { return constants.LocalStorageDriverName }
func (drv *quotaFileDriver) EnsureDir(dir string) error {
	return os.MkdirAll(dir, 0o700)
}

func (drv *quotaFileDriver) List(fullpath string) ([]string, error) {
	if strings.HasSuffix(fullpath, "/"+constants.BlobUploadDir) {
		drv.lists.Add(1)
	}

	entries, err := os.ReadDir(fullpath)
	if err != nil {
		return nil, err
	}

	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, fullpath+"/"+entry.Name())
	}

	return names, nil
}

func (drv *quotaFileDriver) Stat(fullpath string) (driver.FileInfo, error) {
	info, err := os.Stat(fullpath)
	if err != nil {
		return nil, err
	}

	return quotaFileInfo{path: fullpath, size: info.Size(), modTime: info.ModTime(), dir: info.IsDir()}, nil
}

func (drv *quotaFileDriver) Writer(fullpath string, appendBytes bool) (driver.FileWriter, error) {
	flag := os.O_RDWR | os.O_CREATE
	if appendBytes {
		flag |= os.O_APPEND
	} else {
		flag |= os.O_TRUNC
	}

	file, err := os.OpenFile(fullpath, flag, 0o600)
	if err != nil {
		return nil, err
	}

	return &quotaFileWriter{file: file, commits: &drv.commits}, nil
}

func (drv *quotaFileDriver) WriteFile(fullpath string, content []byte) (int, error) {
	return len(content), os.WriteFile(fullpath, content, 0o600)
}

func (drv *quotaFileDriver) Delete(fullpath string) error {
	err := os.Remove(fullpath)
	if errors.Is(err, os.ErrNotExist) {
		return errclass.MarkMissing(err)
	}

	return err
}

func (drv *quotaFileDriver) Move(sourcePath, destPath string) error {
	return os.Rename(sourcePath, destPath)
}
func (drv *quotaFileDriver) ListSubDirs(string) ([]string, error) { return nil, errQuotaDriverUnused }
func (drv *quotaFileDriver) RemoveEmptyDir(string) error          { return errQuotaDriverUnused }
func (drv *quotaFileDriver) DirExists(string) bool                { return false }
func (drv *quotaFileDriver) Reader(string, int64) (io.ReadCloser, error) {
	return nil, errQuotaDriverUnused
}
func (drv *quotaFileDriver) ReadFile(string) ([]byte, error) { return nil, errQuotaDriverUnused }
func (drv *quotaFileDriver) Walk(string, driver.WalkFn) error {
	return errQuotaDriverUnused
}
func (drv *quotaFileDriver) SameFile(string, string) bool { return false }
func (drv *quotaFileDriver) Link(string, string) error    { return errQuotaDriverUnused }
func (drv *quotaFileDriver) RedirectURL(*http.Request, string) (string, error) {
	return "", errQuotaDriverUnused
}

func newQuotaStore(t *testing.T) (*ImageStore, *quotaFileDriver) {
	t.Helper()

	drv := &quotaFileDriver{}

	return &ImageStore{
		rootDir:     t.TempDir(),
		storeDriver: drv,
		lock:        &sync.RWMutex{},
		log:         log.NewTestLogger(),
		metrics:     monitoring.NewNopMetricServer(),
		uploads:     newUploadSessionRegistry(),
	}, drv
}

func TestChunkQuotaRejectsWithoutListingUploads(t *testing.T) {
	store, lists := newQuotaStore(t)
	ctx := WithChunkQuota(context.Background(), 0, 100, 60)
	repo := "repo"

	uuid, err := store.NewBlobUpload(ctx, repo, "")
	require.NoError(t, err)

	_, err = store.PutBlobChunk(ctx, repo, uuid, 0, 59, bytes.NewReader(bytes.Repeat([]byte("a"), 60)))
	require.NoError(t, err)
	require.Equal(t, int32(0), lists.lists.Load())

	over := WithChunkQuota(context.Background(), 0, 100, 50)
	_, err = store.PutBlobChunk(over, repo, uuid, 60, 109, bytes.NewReader(bytes.Repeat([]byte("b"), 50)))
	require.ErrorIs(t, err, zerr.ErrRepoByteQuotaExceeded)
	require.Equal(t, int32(0), lists.lists.Load())

	size, err := store.GetBlobUpload(repo, uuid)
	require.NoError(t, err)
	require.Equal(t, int64(60), size)
}

func TestChunkQuotaRestartUsesFileSize(t *testing.T) {
	store, _ := newQuotaStore(t)
	ctx := WithChunkQuota(context.Background(), 0, 100, 60)
	repo := "repo"

	uuid, err := store.NewBlobUpload(ctx, repo, "")
	require.NoError(t, err)
	_, err = store.PutBlobChunk(ctx, repo, uuid, 0, 59, bytes.NewReader(bytes.Repeat([]byte("a"), 60)))
	require.NoError(t, err)

	src := store.BlobUploadPath(repo, uuid)
	store.uploads.lock.Lock()
	delete(store.uploads.sessions, src)
	store.uploads.lock.Unlock()

	over := WithChunkQuota(context.Background(), 0, 100, 50)
	_, err = store.PutBlobChunk(over, repo, uuid, 60, 109, bytes.NewReader(bytes.Repeat([]byte("b"), 50)))
	require.ErrorIs(t, err, zerr.ErrRepoByteQuotaExceeded)

	size, err := store.GetBlobUpload(repo, uuid)
	require.NoError(t, err)
	require.Equal(t, int64(60), size)
}

func TestChunkQuotaSumsSessionsAfterDropHash(t *testing.T) {
	store, lists := newQuotaStore(t)
	ctx := WithChunkQuota(context.Background(), 0, 100, 60)
	repo := "repo"

	first, err := store.NewBlobUpload(ctx, repo, "")
	require.NoError(t, err)
	_, err = store.PutBlobChunk(ctx, repo, first, 0, 59, bytes.NewReader(bytes.Repeat([]byte("a"), 60)))
	require.NoError(t, err)

	session := store.uploads.get(store.BlobUploadPath(repo, first))
	session.operationMu.Lock()
	session.dropHash()
	session.operationMu.Unlock()
	require.Equal(t, int64(0), session.hashed)
	require.Equal(t, int64(60), session.length)

	second, err := store.NewBlobUpload(WithChunkQuota(context.Background(), 0, 100, 50), repo, "")
	require.NoError(t, err)
	_, err = store.PutBlobChunk(WithChunkQuota(context.Background(), 0, 100, 50), repo, second, 0, 49,
		bytes.NewReader(bytes.Repeat([]byte("b"), 50)))
	require.ErrorIs(t, err, zerr.ErrRepoByteQuotaExceeded)
	require.Equal(t, int32(0), lists.lists.Load())

	other, err := store.NewBlobUpload(WithChunkQuota(context.Background(), 0, 100, 90), "other", "")
	require.NoError(t, err)
	_, err = store.PutBlobChunk(WithChunkQuota(context.Background(), 0, 100, 90), "other", other, 0, 89,
		bytes.NewReader(bytes.Repeat([]byte("c"), 90)))
	require.NoError(t, err)
}

func TestFinishAcceptSeesWriterSizeAndSkipsCommit(t *testing.T) {
	store, drv := newQuotaStore(t)
	repo := "repo"
	body := bytes.Repeat([]byte("a"), 10)
	ctx := context.Background()

	uuid, err := store.NewBlobUpload(ctx, repo, "")
	require.NoError(t, err)
	_, err = store.PutBlobChunk(ctx, repo, uuid, 0, 9, bytes.NewReader(body))
	require.NoError(t, err)

	err = store.FinishBlobUploadAccepted(repo, uuid, nil, godigest.FromBytes(body), func(size int64) error {
		require.Equal(t, int64(10), size)

		return zerr.ErrRepoByteQuotaExceeded
	})
	require.ErrorIs(t, err, zerr.ErrRepoByteQuotaExceeded)
	require.Equal(t, int32(0), drv.commits.Load())

	size, err := store.GetBlobUpload(repo, uuid)
	require.NoError(t, err)
	require.Equal(t, int64(10), size)
}
