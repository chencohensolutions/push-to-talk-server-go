package resolver

import (
	"fmt"

	"github.com/vektah/gqlparser/v2/gqlerror"
)

// Codes a device acts on, sent as extensions.code of a GraphQL error. Other errors are for the log: a device shows
// them as a server problem.
const (
	// CodeUnauthorized: no client certificate was sent for a field that needs one (auth.RequireUserUnlessPublic), or
	// the certificate isn't an enrolled device's (serverInfo.deviceNumber, me).
	CodeUnauthorized = "UNAUTHORIZED"
	// CodeNotAdmin: createEnrollmentLink from a user not in config.json's "admins".
	CodeNotAdmin = "NOT_ADMIN"
	// CodeUnknownUser: createEnrollmentLink for a user the server doesn't have.
	CodeUnknownUser = "UNKNOWN_USER"
)

// coded is an error with a code devices act on.
func coded(code, format string, args ...any) error {
	return &gqlerror.Error{Message: fmt.Sprintf(format, args...), Extensions: map[string]any{"code": code}}
}

// Codes of the keys, pairing and contacts fields (messaging.graphql).
const (
	// CodeNotEnrolled: a certificate made outside enrollment (device number 0) can't keep keys or messages.
	CodeNotEnrolled = "NOT_ENROLLED"
	// CodeInvalidKey: a key, signature, id or registration id of the wrong size or range, or not base64.
	CodeInvalidKey = "INVALID_KEY"
	// CodeMissingKeys: a device's first uploadPrekeys without its signed and last-resort Kyber prekeys.
	CodeMissingKeys = "MISSING_KEYS"
	// CodeIdentityKeyMismatch: uploadPrekeys with an identity key that isn't the user's.
	CodeIdentityKeyMismatch = "IDENTITY_KEY_MISMATCH"
	// CodeNoIdentityKey: the user has no identity key yet (prekeyBundles of a user no device uploaded keys for).
	CodeNoIdentityKey = "NO_IDENTITY_KEY"
	// CodeOtherDevicesActive: replaceIdentityKey while another device of the user still has keys.
	CodeOtherDevicesActive = "OTHER_DEVICES_ACTIVE"
	// CodeNoPairing: confirmPair with a user the caller wasn't introduced to by a pairing token.
	CodeNoPairing = "NO_PAIRING"
	// CodeRateLimited: too many pairing tokens at once.
	CodeRateLimited = "RATE_LIMITED"
	// CodeTooManyWatches: watchArrival from a device that has 500 watches already.
	CodeTooManyWatches = "TOO_MANY_WATCHES"
)

// Codes of the invite fields (invite.graphql).
const (
	// CodeInvitesOff: the server's config.json has "invites": false.
	CodeInvitesOff = "INVITES_OFF"
	// CodeInvalidEmail: createInvite with something that isn't one plain email address.
	CodeInvalidEmail = "INVALID_EMAIL"
	// CodeNotYours: removeInvitedUser of a user who didn't join by the caller's invite in the last 7 days.
	CodeNotYours = "NOT_YOURS"
)

// Codes of the push and presence fields (push.graphql).
const (
	// CodeInvalidToken: registerPush with a token that can't be an FCM registration token.
	CodeInvalidToken = "INVALID_TOKEN"
)

// Codes of the group fields (groups.graphql).
const (
	// CodeNoGroup: no group has this id, or the caller isn't in it.
	CodeNoGroup = "NO_GROUP"
	// CodeNotOwner: a change only the group's owner can make.
	CodeNotOwner = "NOT_OWNER"
	// CodeNotMember: leaving, or taking out, a user who isn't in the group.
	CodeNotMember = "NOT_MEMBER"
	// CodeNotInvited: acceptGroupInvite without an invitation.
	CodeNotInvited = "NOT_INVITED"
	// CodeOwnerCantLeave: the owner leaving, or taking itself out; it deletes the group instead.
	CodeOwnerCantLeave = "OWNER_CANT_LEAVE"
	// CodeGroupFull: inviting past 50 members and invited.
	CodeGroupFull = "GROUP_FULL"
	// CodeTooManyGroups: creating past 200 groups owned.
	CodeTooManyGroups = "TOO_MANY_GROUPS"
)

// Codes of the live talk fields (talk.graphql).
const (
	// CodeLiveOff: the server has no LiveKit ("livekit" in config.json).
	CodeLiveOff = "LIVE_OFF"
	// CodeRecordingOff: this server doesn't save calls (no LiveKit).
	CodeRecordingOff = "RECORDING_OFF"
	// CodeNotInCall: recordCall or stopRecordingCall from a device that isn't in the call's room.
	CodeNotInCall = "NOT_IN_CALL"
	// CodeNotRecording: logCallEvent for a call that isn't being kept now.
	CodeNotRecording = "NOT_RECORDING"
)

// Codes of the backup fields (backup.graphql).
const (
	// CodeInvalidLink: connectJournal with something that isn't a link Journal made.
	CodeInvalidLink = "INVALID_LINK"
	// CodeInvalidCode: connectJournal with a link whose code is wrong, used or expired.
	CodeInvalidCode = "INVALID_CODE"
	// CodeJournalUnreachable: connectJournal with a link to a Journal server this server can't reach.
	CodeJournalUnreachable = "JOURNAL_UNREACHABLE"
	// CodeNoJournal: the user has no Journal connected.
	CodeNoJournal = "NO_JOURNAL"
	// CodeInvalidFile: backUpFiles with a file described wrongly.
	CodeInvalidFile = "INVALID_FILE"
	// CodeBackupFull: too many of the user's files wait already.
	CodeBackupFull = "BACKUP_FULL"
)
