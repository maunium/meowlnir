package protections

import (
	"context"
	"strings"

	"github.com/rs/zerolog"
	"go.mau.fi/util/exstrings"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/format"

	"go.mau.fi/meowlnir/policyeval"
)

type MessageLength struct {
	MaxCharacters          uint `json:"max_characters,omitzero"`
	MaxNewlines            uint `json:"max_newlines,omitzero"`
	MaxConsecutiveNewLines uint `json:"max_consecutive_newlines,omitzero"`
}

func (m *MessageLength) Execute(ctx context.Context, p policyeval.ProtectionParams) (block bool, err error) {
	if p.Evt.Type != event.EventMessage {
		return false, nil
	}

	parsed := p.Evt.Content.AsMessage()
	switch parsed.MsgType {
	case event.MsgText, event.MsgEmote, event.MsgNotice:
	case event.MsgImage, event.MsgAudio, event.MsgVideo, event.MsgFile:
		if parsed.Body == parsed.FileName {
			return false, nil
		}
	default:
		// Any other msgtype won't render as text so the length check wouldn't make sense
		return false, nil
	}
	if !m.checkSize(parsed.Body) {
		return true, nil
	}
	if parsed.Format == event.FormatHTML {
		plain := format.HTMLToText(parsed.FormattedBody)
		zerolog.Ctx(ctx).Trace().
			Str("html", parsed.FormattedBody).
			Str("plain", plain).
			Msg("Interpreted HTML to plain text for length check")
		if !m.checkSize(plain) {
			return true, nil
		}
	}
	return false, nil
}

func (m *MessageLength) checkSize(text string) (allowed bool) {
	if m.MaxCharacters > 0 && uint(len(text)) > m.MaxCharacters {
		return false
	}
	if m.MaxNewlines > 0 && uint(strings.Count(text, "\n")) > m.MaxNewlines {
		return false
	}
	if m.MaxConsecutiveNewLines > 0 && uint(exstrings.LongestSequenceOf(text, '\n')) > m.MaxConsecutiveNewLines {
		return false
	}
	return true
}

func init() {
	policyeval.RegisterProtection[MessageLength]("message_length", true, 0)
}
