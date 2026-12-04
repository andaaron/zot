package imagestore

import (
	"context"
	"fmt"
	"math"

	zerr "zotregistry.dev/zot/v2/errors"
	mcommon "zotregistry.dev/zot/v2/pkg/meta/common"
)

// chunkQuota is the maxRepoBytes charge for one chunk whose size is already known.
type chunkQuota struct {
	// committed is the tag-rooted repository size. Upload sessions are not part of it.
	committed int64
	// limit is maxRepoBytes for the store. Zero or less turns the check off.
	limit int64
	// extra is the number of new bytes this request will write. The session's
	// on-disk size is already in the in-memory sum, so extra is only the new chunk.
	extra int64
}

type chunkQuotaKey struct{}

// WithChunkQuota attaches a byte-quota check to ctx. The store applies it
// after it has set the session length from the open writer, and before it
// copies extra bytes.
func WithChunkQuota(ctx context.Context, committed, limit, extra int64) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}

	return context.WithValue(ctx, chunkQuotaKey{}, chunkQuota{
		committed: committed,
		limit:     limit,
		extra:     extra,
	})
}

func chunkQuotaFrom(ctx context.Context) (chunkQuota, bool) {
	if ctx == nil {
		return chunkQuota{}, false
	}

	quota, ok := ctx.Value(chunkQuotaKey{}).(chunkQuota)

	return quota, ok
}

func (is *ImageStore) uploadPrefix(repo string) string {
	return is.BlobUploadPath(repo, "") + "/"
}

// UploadSessionBytes sums lengths recorded on sessions this process holds for
// repo. excludeUUID, when set, is omitted so a finishing upload is not added
// twice on top of its own total size.
func (is *ImageStore) UploadSessionBytes(repo, excludeUUID string) (int64, error) {
	exclude := ""
	if excludeUUID != "" {
		exclude = is.BlobUploadPath(repo, excludeUUID)
	}

	return is.uploads.sum(is.uploadPrefix(repo), exclude)
}

// rejectChunkOverQuota refuses the chunk when committed repository size plus
// the in-memory session total plus the new bytes would pass the limit. The
// caller has already stored this session's on-disk size, so the sum includes
// it and extra is only the new bytes. No quota on ctx means the check is off.
func (is *ImageStore) rejectChunkOverQuota(ctx context.Context, repo string) error {
	quota, ok := chunkQuotaFrom(ctx)
	if !ok || quota.limit <= 0 {
		return nil
	}

	held, err := is.uploads.sum(is.uploadPrefix(repo), "")
	if err != nil {
		return err
	}

	current, err := addNonNeg(quota.committed, held)
	if err != nil {
		return err
	}

	projected, err := addNonNeg(current, quota.extra)
	if err != nil {
		return err
	}

	return mcommon.EnforceByteQuota(current, projected, quota.limit)
}

func addNonNeg(left, right int64) (int64, error) {
	if right < 0 || left > math.MaxInt64-right {
		return 0, fmt.Errorf("%w: aggregate size overflow", zerr.ErrInvalidRepoSize)
	}

	return left + right, nil
}
