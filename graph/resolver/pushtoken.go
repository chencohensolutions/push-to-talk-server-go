package resolver

import "unicode"

// checkPushToken refuses a push token (FCM's or Apple's) over maxPushToken characters, or with spaces, control or
// non-ASCII characters (INVALID_TOKEN).
func checkPushToken(text string) error {
	if len(text) > maxPushToken {
		return coded(CodeInvalidToken, "a push token is at most %d characters", maxPushToken)
	}
	for _, c := range text {
		if unicode.IsSpace(c) || unicode.IsControl(c) || c > unicode.MaxASCII {
			return coded(CodeInvalidToken, "a push token has no spaces, control or non-ASCII characters")
		}
	}
	return nil
}
