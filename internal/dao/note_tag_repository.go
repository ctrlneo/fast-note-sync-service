package dao

import (
	"context"
	"sort"
	"strconv"
	"strings"

	"github.com/haierkeys/fast-note-sync-service/internal/domain"
	"github.com/haierkeys/fast-note-sync-service/internal/model"
	"gorm.io/gorm"
)

type noteTagRepository struct {
	dao             *Dao
	customPrefixKey string
}

// NewNoteTagRepository creates a NoteTagRepository backed by the per-user database.
// NewNoteTagRepository 创建基于用户库的 NoteTagRepository。
func NewNoteTagRepository(dao *Dao) domain.NoteTagRepository {
	return &noteTagRepository{dao: dao, customPrefixKey: "user_"}
}

func (r *noteTagRepository) GetKey(uid int64) string {
	return r.customPrefixKey + strconv.FormatInt(uid, 10)
}

func init() {
	RegisterModel(ModelConfig{
		Name: "NoteTag",
		RepoFactory: func(d *Dao) daoDBCustomKey {
			return NewNoteTagRepository(d).(daoDBCustomKey)
		},
	})
}

func (r *noteTagRepository) db(uid int64) (*gorm.DB, error) {
	key := r.GetKey(uid)
	d := r.dao.ResolveDB(key)
	if d == nil {
		return nil, gorm.ErrInvalidDB
	}
	onceKey := key + "#noteTag@" + key
	if _, loaded := r.dao.onceKeys.LoadOrStore(onceKey, true); !loaded {
		if err := model.AutoMigrate(d, "NoteTag"); err != nil {
			r.dao.onceKeys.Delete(onceKey)
			return nil, err
		}
	}
	return d, nil
}

func (r *noteTagRepository) executeWrite(ctx context.Context, uid int64, fn func(*gorm.DB) error) error {
	d, err := r.db(uid)
	if err != nil {
		return err
	}
	if r.dao.writeQueueMgr != nil {
		return r.dao.ExecuteWrite(ctx, uid, r, fn)
	}
	return fn(d.WithContext(ctx))
}

func (r *noteTagRepository) ReplaceForNote(ctx context.Context, noteID int64, tags []string, vaultID, uid int64, source string) error {
	tags = normalizeTags(tags)
	return r.executeWrite(ctx, uid, func(d *gorm.DB) error {
		return d.Transaction(func(tx *gorm.DB) error {
			if err := tx.Where("note_id = ? AND uid = ?", noteID, uid).
				Delete(&model.NoteTag{}).Error; err != nil {
				return err
			}
			if len(tags) == 0 {
				return nil
			}
			rows := make([]*model.NoteTag, 0, len(tags))
			for _, tag := range tags {
				rows = append(rows, &model.NoteTag{
					NoteID:  noteID,
					Tag:     tag,
					VaultID: vaultID,
					UID:     uid,
					Source:  source,
				})
			}
			return tx.CreateInBatches(rows, 200).Error
		})
	})
}

func (r *noteTagRepository) DeleteByNoteID(ctx context.Context, noteID, uid int64) error {
	return r.executeWrite(ctx, uid, func(d *gorm.DB) error {
		return d.Where("note_id = ? AND uid = ?", noteID, uid).
			Delete(&model.NoteTag{}).Error
	})
}

func (r *noteTagRepository) DeleteByVaultID(ctx context.Context, vaultID, uid int64) error {
	return r.executeWrite(ctx, uid, func(d *gorm.DB) error {
		return d.Where("vault_id = ? AND uid = ?", vaultID, uid).
			Delete(&model.NoteTag{}).Error
	})
}

func (r *noteTagRepository) ListByVault(ctx context.Context, vaultID, uid int64, prefix, scope string, limit int) ([]*domain.TagCount, error) {
	d, err := r.db(uid)
	if err != nil {
		return nil, err
	}
	type row struct {
		Tag   string
		Count int
	}
	var rows []row
	q := d.WithContext(ctx).Model(&model.NoteTag{}).
		Select("tag, COUNT(DISTINCT note_id) AS count").
		Where("vault_id = ? AND uid = ?", vaultID, uid)
	if p := strings.TrimSpace(prefix); p != "" {
		q = q.Where("LOWER(tag) LIKE ?", strings.ToLower(p)+"%")
	}
	// scope: 'frontmatter' includes frontmatter and both-source tags, 'inline'
	// includes inline and both-source tags, 'all'/empty keeps every source.
	// A tag seen in both places is counted under both scopes, so the two lists
	// are not a partition of 'all'.
	// scope：frontmatter 包含 frontmatter 及同时存在两处来源的标签，inline 包含内联
	// 及两处来源的标签，all/空 看全部来源。两处都出现的标签会同时计入两个 scope，因此两者不是 all 的划分。
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "frontmatter":
		q = q.Where("source IN ?", []string{TagSourceFrontmatter, TagSourceBoth})
	case "inline":
		q = q.Where("source IN ?", []string{TagSourceInline, TagSourceBoth})
	}
	q = q.Group("tag").Order("count DESC, tag ASC")
	if limit > 0 {
		q = q.Limit(limit)
	}
	if err := q.Scan(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]*domain.TagCount, 0, len(rows))
	for _, r := range rows {
		out = append(out, &domain.TagCount{Tag: r.Tag, Count: r.Count})
	}
	return out, nil
}

func (r *noteTagRepository) GetTagsByNoteID(ctx context.Context, noteID, uid int64) ([]string, error) {
	d, err := r.db(uid)
	if err != nil {
		return nil, err
	}
	var tags []string
	if err := d.WithContext(ctx).Model(&model.NoteTag{}).
		Where("note_id = ? AND uid = ?", noteID, uid).
		Order("tag ASC").Pluck("tag", &tags).Error; err != nil {
		return nil, err
	}
	return tags, nil
}

func (r *noteTagRepository) RebuildForVault(ctx context.Context, vaultID, uid int64) (int, error) {
	d, err := r.db(uid)
	if err != nil {
		return 0, err
	}
	var notes []*model.Note
	if err := d.WithContext(ctx).Select("id", "content").
		Where("vault_id = ? AND action <> ?", vaultID, "delete").
		Find(&notes).Error; err != nil {
		return 0, err
	}
	if err := r.DeleteByVaultID(ctx, vaultID, uid); err != nil {
		return 0, err
	}
	written := 0
	for _, n := range notes {
		// Note bodies live in files; the column only holds bodies not yet moved to one.
		// 笔记正文存于文件；数据库列仅保留尚未迁移到文件的正文。
		content, exists, err := r.dao.LoadContentFromFile(r.dao.GetNoteFolderPath(uid, n.ID), "content.txt")
		if err != nil || !exists {
			content = n.Content
		}
		tags, source := ExtractTags(content)
		if len(tags) == 0 {
			continue
		}
		if err := r.ReplaceForNote(ctx, n.ID, tags, vaultID, uid, source); err != nil {
			return written, err
		}
		written += len(tags)
	}
	return written, nil
}

// normalizeTags reuses the shared tag grammar: trim '#', drop blanks, de-dupe
// case-insensitively (original casing preserved), then sort for stable output.
// normalizeTags 复用统一的标签规则：去掉 '#'、剔除空值、忽略大小写去重（保留原始大小写），再排序以稳定输出。
func normalizeTags(tags []string) []string {
	out := dedupeTags(tags)
	sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i]) < strings.ToLower(out[j]) })
	return out
}
