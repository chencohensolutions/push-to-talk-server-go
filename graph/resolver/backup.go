package resolver

import (
	"encoding/base64"
	"errors"

	"github.com/chencohensolutions/push-to-talk-server-go/backup"
	"github.com/chencohensolutions/push-to-talk-server-go/discovery"
	"github.com/chencohensolutions/push-to-talk-server-go/graph/model"
	"github.com/chencohensolutions/push-to-talk-server-go/store"
)

// maxBackupFiles is how many files one backUpFiles or backupStates may name.
const maxBackupFiles = 100

// backupOf is user's backup as it is now.
func (r *Resolver) backupOf(user string) (*model.Backup, error) {
	status, err := r.Backups.Status(user)
	if err != nil {
		return nil, err
	}
	if status.Link == nil {
		return &model.Backup{}, nil
	}
	c := status.Counts
	out := &model.Backup{Paused: status.Link.Paused, Waiting: c.Waiting, Saved: c.Saved, Gone: c.Gone, Failed: c.Failed,
		Journal: &model.BackupJournal{Owner: status.Link.Owner, ServerID: discovery.FormatID(status.Link.Fingerprint),
			ConnectedAt: status.Link.ConnectedAt}}
	if !c.LastSaved.IsZero() {
		out.LastSavedAt = &c.LastSaved
	}
	if status.Problem != backup.NoProblem {
		problem := model.BackupProblem(status.Problem)
		out.Problem = &problem
	}
	return out, nil
}

// backupError gives package backup's errors the codes a phone acts on.
func backupError(err error) error {
	var invalid *backup.InvalidFileError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &invalid):
		return coded(CodeInvalidFile, "%s", invalid.Reason)
	case errors.Is(err, backup.ErrInvalidLink):
		return coded(CodeInvalidLink, "%v", err)
	case errors.Is(err, backup.ErrInvalidCode):
		return coded(CodeInvalidCode, "%v", err)
	case errors.Is(err, backup.ErrRateLimited):
		return coded(CodeRateLimited, "%v", err)
	case errors.Is(err, backup.ErrUnreachable):
		return coded(CodeJournalUnreachable, "%v", err)
	case errors.Is(err, backup.ErrNotConnected):
		return coded(CodeNoJournal, "%v", err)
	case errors.Is(err, backup.ErrFull):
		return coded(CodeBackupFull, "%v", err)
	}
	return err
}

func backupState(s store.BackupState) model.BackupState {
	switch s {
	case store.BackupSaved:
		return model.BackupStateSaved
	case store.BackupGone:
		return model.BackupStateGone
	case store.BackupFailed:
		return model.BackupStateFailed
	}
	return model.BackupStateWaiting
}

func backupRequest(in *model.BackupFileInput) (backup.Request, error) {
	key, err := base64.StdEncoding.DecodeString(in.Key)
	if err != nil {
		return backup.Request{}, coded(CodeInvalidFile, "a file's key is base64")
	}
	m := in.Message
	r := backup.Request{Blob: in.Blob, Part: backup.Media, Key: key, File: backup.File{FileName: in.FileName,
		MimeType: in.MimeType, TakenAt: in.TakenAt, Width: in.Width, Height: in.Height,
		Message: backup.Message{ID: m.ID, Item: m.Item, Chat: m.Chat, ChatName: m.ChatName, From: m.From, FromName: m.FromName,
			Mine: m.Mine, SentAt: m.SentAt, Caption: deref(m.Caption)}}}
	if in.Part == model.BackupPartVoice {
		r.Part = backup.Voice
	}
	switch in.Kind {
	case model.BackupKindPhoto:
		r.File.Kind = "photo"
	case model.BackupKindVideo:
		r.File.Kind = "video"
	case model.BackupKindAudio:
		r.File.Kind = "audio"
	}
	if in.DurationMs != nil {
		ms := int64(*in.DurationMs)
		r.File.DurationMs = &ms
	}
	if o := in.PreviewOf; o != nil {
		r.File.PreviewOf = &backup.Original{Sha256: o.Sha256, Size: int64(o.Size), FileName: o.FileName}
	}
	return r, nil
}
