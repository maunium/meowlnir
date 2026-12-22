//go:build goexperiment.jsonv2 || go1.27

package policyeval

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/rs/zerolog"
	"go.mau.fi/util/exerrors"
	"go.mau.fi/util/jsontime"
	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto/canonicaljson"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/federation/pdu"
	"maunium.net/go/mautrix/format"
	"maunium.net/go/mautrix/id"

	"go.mau.fi/meowlnir/bot"
	"go.mau.fi/meowlnir/synapsedb"

	"go.mau.fi/meowlnir/database"
	"go.mau.fi/meowlnir/policylist"
)

type BlockRecommendation struct {
	Error        error            `json:"error,omitempty"`
	Match        policylist.Match `json:"match,omitempty"`
	DisplayError string           `json:"display_error,omitempty"`
}

func (ps *PolicyServer) getRecommendation(
	ctx context.Context,
	pdu *pdu.PDU,
	roomVersion id.RoomVersion,
	evaluator *PolicyEvaluator,
	isOrigin bool,
) (allowReason string, rec *BlockRecommendation, err error) {
	defer func() {
		if allowReason == "" && err == nil {
			go ps.sendNotification(context.WithoutCancel(ctx), evaluator, pdu, rec)
		}
	}()
	if pdu.Sender == evaluator.Bot.UserID || evaluator.Admins.Has(pdu.Sender) {
		return "admin", nil, nil
	}
	err = evaluator.loadingComplete.Wait(ctx)
	if err != nil {
		return "", nil, err
	}
	watchedLists := evaluator.GetWatchedLists()
	evtType := event.Type{Type: pdu.Type, Class: event.MessageEventType}
	if pdu.StateKey != nil {
		evtType.Class = event.StateEventType
	}
	match := evaluator.Store.MatchUser(watchedLists, pdu.Sender)
	if match != nil {
		recs := match.Recommendations()
		if recs.BanOrUnban != nil && recs.BanOrUnban.Recommendation != event.PolicyRecommendationUnban {
			return "", &BlockRecommendation{Match: match, DisplayError: "You are banned in this room"}, nil
		} else if recs.Mute != nil && evtType != event.StateMember {
			return "", &BlockRecommendation{Match: match, DisplayError: fmt.Sprintf("You are muted in this room: %s", recs.Mute.Reason)}, nil
		}
	}
	match = evaluator.Store.MatchServer(watchedLists, pdu.Sender.Homeserver())
	if match != nil {
		recs := match.Recommendations()
		if recs.BanOrUnban != nil && recs.BanOrUnban.Recommendation != event.PolicyRecommendationUnban {
			return "", &BlockRecommendation{Match: match, DisplayError: "You are banned in this room"}, nil
		} else if recs.Mute != nil && evtType != event.StateMember {
			return "", &BlockRecommendation{Match: match, DisplayError: fmt.Sprintf("You are muted in this room: %s", recs.Mute.Reason)}, nil
		}
	}
	match = evaluator.Store.MatchRoom(watchedLists, pdu.RoomID)
	if match != nil {
		recs := match.Recommendations()
		if recs.Mute != nil && evtType != event.StateMember {
			return "", &BlockRecommendation{Match: match, DisplayError: "This room is currently muted"}, nil
		}
	}
	if pdu.StateKey == nil && !pdu.VerifyContentHash() {
		return "", &BlockRecommendation{
			Error:        fmt.Errorf("mismatching content hash"),
			DisplayError: "Event is malformed",
		}, nil
	}
	if evaluator.rawProtections != nil {
		clientEvt, err := pdu.ToClientEvent(roomVersion)
		if err != nil {
			zerolog.Ctx(ctx).Err(err).
				Stringer("room_id", pdu.RoomID).
				Msg("Failed to convert PDU to client event")
			return "", &BlockRecommendation{
				Error:        fmt.Errorf("failed to convert PDU to client event: %w", err),
				DisplayError: "Event is malformed",
			}, nil
		}
		var parseFailed bool
		if parseErr := clientEvt.Content.ParseRaw(clientEvt.Type); parseErr != nil {
			parseFailed = !errors.Is(parseErr, event.ErrContentAlreadyParsed) &&
				!errors.Is(parseErr, event.ErrUnsupportedContentType)
			evaluator.Bot.Log.Err(parseErr).
				Stringer("room_id", pdu.RoomID).
				Stringer("event_id", clientEvt.ID).
				Msg("Failed to parse event content")
		}
		ctx = zerolog.Ctx(ctx).With().
			Stringer("room_id", pdu.RoomID).
			Stringer("event_id", clientEvt.ID).
			Logger().WithContext(ctx)
		if evaluator.ShouldExecuteProtections(ctx, clientEvt, true) {
			for name, prot := range evaluator.orderedProtections {
				zerolog.Ctx(ctx).Trace().Str("protection", name).Msg("Evaluating protection")
				rec, err := prot.Execute(ctx, ProtectionParams{
					Eval:        evaluator,
					Evt:         clientEvt,
					Policy:      true,
					IsOrigin:    isOrigin,
					ParseFailed: parseFailed,
				})
				if err != nil {
					zerolog.Ctx(ctx).Err(err).
						Stringer("room_id", pdu.RoomID).
						Stringer("event_id", clientEvt.ID).
						Str("protection", name).
						Msg("Failed to execute protection")
					continue
				}
				zerolog.Ctx(ctx).Trace().Bool("spam", rec).Str("protection", name).Msg("Evaluated protection")
				if rec {
					return "", &BlockRecommendation{
						Error:        fmt.Errorf("protection %q rejected event", name),
						DisplayError: "This message has been rejected as probable spam",
					}, nil
				}
			}
		}
	}
	return "no reason to disallow", nil, nil
}

func (ps *PolicyServer) sendNotification(ctx context.Context, eval *PolicyEvaluator, evt *pdu.PDU, rec *BlockRecommendation) {
	if rec == nil {
		return
	}
	notifyRoom := eval.protectedRoomsEvent.PolicyServerNotificationRoom
	if notifyRoom == "" {
		return
	}
	if eval.Untrusted {
		eval.protectedRoomsLock.RLock()
		eligible := eval.canReceiveNotificationsUnlocked(notifyRoom)
		eval.protectedRoomsLock.RUnlock()
		if !eligible {
			return
		}
	}
	srcMeta := eval.getProtectedRoomMeta(evt.RoomID)

	marshalled, err := json.Marshal(evt, jsontext.WithIndent("  "))
	if err != nil {
		marshalled = fmt.Appendf([]byte{}, "\"non JSON object: %v\"", err)
	} else if len(marshalled) > 30000 {
		marshalled = exerrors.Must(json.Marshal(evt))
	}
	if len(marshalled) > 30000 {
		marshalled = fmt.Appendf(
			[]byte{},
			"%s[%.2f KiB trimmed]",
			marshalled[:30000],
			float64(len(marshalled)-30000)/1024.0,
		)
	}
	var errMsg string
	if rec.Error != nil {
		errMsg = rec.Error.Error()
	} else {
		errMsg = rec.DisplayError
	}
	var ageDisclaimer string
	if age := time.Since(time.UnixMilli(evt.OriginServerTS)); age > 24*time.Hour {
		ageDisclaimer = fmt.Sprintf(" (⌛ event was created %s ago)", age.String())
	}
	content := fmt.Sprintf(
		"Event %s%s by %s blocked in %s: %s\n<details><summary>Event JSON</summary>\n\n```json\n%s\n```\n</details>",
		format.SafeMarkdownCode(evt.Type),
		ageDisclaimer,
		format.MarkdownMention(evt.Sender),
		format.MarkdownMentionRoomID(srcMeta.Name, evt.RoomID, ps.Federation.ServerName),
		errMsg,
		marshalled,
	)
	eval.Bot.SendNoticeOpts(
		ctx,
		notifyRoom,
		content,
		&bot.SendNoticeOpts{
			AllowHTML: true,
			Extra: map[string]any{
				"fi.mau.meowlnir.notification_metadata": map[string]any{
					"room_id":          evt.RoomID,
					"event_id":         evt.InternalMeta.EventID,
					"sender":           evt.Sender,
					"event_type":       evt.Type,
					"state_key":        evt.StateKey,
					"origin_server_ts": evt.OriginServerTS,
					"recommendation":   rec,
				},
			},
		},
	)
}

const PolicyServerKeyID id.KeyID = "ed25519:policy_server"

func (ps *PolicyServer) HandleSign(
	ctx context.Context,
	roomVersion id.RoomVersion,
	evt *pdu.PDU,
	evaluator *PolicyEvaluator,
	originServer string,
) (string, error) {
	if ps.SigningKey == nil {
		return "", errors.New("policy server is not configured with a signing key")
	}
	evtID, err := evt.GetEventID(roomVersion)
	if err != nil {
		return "", fmt.Errorf("failed to calculate event ID: %w", err)
	}
	evt.InternalMeta.EventID = evtID
	log := zerolog.Ctx(ctx).With().
		Stringer("room_id", evt.RoomID).
		Stringer("event_id", evtID).
		Logger()
	sig, err := ps.DB.PSSignature.Get(ctx, evtID)
	if err != nil {
		return "", fmt.Errorf("failed to fetch signature from database: %w", err)
	} else if sig != nil {
		log.Trace().
			Time("cached_at", sig.CreatedAt.Time).
			Str("signature", sig.Signature).
			Msg("Using cached result for sign request")
		if sig.Signature == "" {
			return "This message was already rejected previously", nil
		}
		evt.AddSignature(ps.Federation.ServerName, PolicyServerKeyID, sig.Signature)
		return "", nil
	}

	log.Trace().Any("event", evt).Msg("Checking event received by policy server")
	isFromOrigin := originServer == evt.Sender.Homeserver()
	ctx = context.WithoutCancel(ctx)
	allowReason, blockRec, err := ps.getRecommendation(
		ctx,
		evt,
		roomVersion,
		evaluator,
		isFromOrigin,
	)
	if err != nil {
		return "", err
	}
	if blockRec != nil {
		// Don't sign spam events
		log.Debug().Any("recommendation", blockRec).Msg("Event rejected for spam")
		if !isFromOrigin {
			err = ps.DB.PSSignature.Put(ctx, &database.PSSignature{
				EventID:   evtID,
				Signature: "",
				CreatedAt: jsontime.UnixMilliNow(),
			})
			if err != nil {
				log.Warn().Err(err).Msg("Failed to store event rejection in database")
			}
		}
		return blockRec.DisplayError, nil
	}
	log.Trace().Str("allow_reason", allowReason).Msg("Event accepted")

	err = evt.Sign(roomVersion, ps.Federation.ServerName, PolicyServerKeyID, ps.SigningKey.Priv)
	if err != nil {
		return "", fmt.Errorf("failed to add signature to PDU: %w", err)
	}
	newSig, ok := evt.Signatures[ps.Federation.ServerName][PolicyServerKeyID]
	if !ok {
		return "", errors.New("failed to retrieve signature after signing")
	}
	fullEvt, err := canonicaljson.Marshal(evt)
	if err != nil {
		return "", fmt.Errorf("failed to marshal signed PDU: %w", err)
	} else if len(fullEvt) >= 64*1024 {
		return "", mautrix.MTooLarge.WithMessage("Signed PDU is too large (%d bytes)", len(fullEvt))
	}
	err = ps.DB.PSSignature.Put(ctx, &database.PSSignature{
		EventID:   evtID,
		Signature: newSig,
		CreatedAt: jsontime.UnixMilliNow(),
	})
	if err != nil {
		return "", fmt.Errorf("failed to store signature in database: %w", err)
	}
	return "", nil
}

const policyServerSupported = true

func (ps *PolicyServer) PreSignEvents(ctx context.Context, createEvt *event.CreateEventContent, events map[id.EventID]*synapsedb.OldEvent) (signed, failed int, err error) {
	serverName := ps.Federation.ServerName
	signatures := make([]*database.PSSignature, 0, len(events))
	log := zerolog.Ctx(ctx)
	for _, evt := range events {
		if evt.Reject {
			signatures = append(signatures, &database.PSSignature{EventID: evt.EventID})
			signed++
			continue
		}
		var p *pdu.PDU
		err = json.Unmarshal(evt.PDU, &p)
		if err != nil {
			log.Err(err).Stringer("pdu_id", evt.EventID).Msg("Failed to parse event")
		} else if canonEventID, err := p.GetEventID(createEvt.RoomVersion); err != nil {
			log.Err(err).Stringer("pdu_id", evt.EventID).Msg("Failed to calculate event ID")
		} else if canonEventID != evt.EventID {
			log.Err(err).
				Stringer("pdu_id", evt.EventID).
				Stringer("calculated_pdu_id", canonEventID).
				Msg("Event ID mismatch")
		} else if err = p.Sign(createEvt.RoomVersion, serverName, PolicyServerKeyID, ps.SigningKey.Priv); err != nil {
			log.Err(err).Stringer("pdu_id", evt.EventID).Msg("Failed to sign event")
		} else {
			signatures = append(signatures, &database.PSSignature{
				EventID:   canonEventID,
				Signature: p.Signatures[serverName][PolicyServerKeyID],
			})
			signed++
			continue
		}
		failed++
	}
	err = ps.DB.PSSignature.PutMany(ctx, signatures)
	return
}
