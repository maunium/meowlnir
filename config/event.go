package config

import (
	"encoding/json/jsontext"
	"reflect"

	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
)

var (
	StateWatchedLists   = event.Type{Type: "fi.mau.meowlnir.watched_lists", Class: event.StateEventType}
	StateProtectedRooms = event.Type{Type: "fi.mau.meowlnir.protected_rooms", Class: event.StateEventType}
)

type WatchedPolicyList struct {
	RoomID       id.RoomID `json:"room_id" yaml:"room_id"`
	Name         string    `json:"name,omitempty" yaml:"name"`
	Shortcode    string    `json:"shortcode,omitempty" yaml:"shortcode"`
	DontApply    bool      `json:"dont_apply,omitzero" yaml:"dont_apply"`
	DontApplyACL bool      `json:"dont_apply_acl,omitzero" yaml:"dont_apply_acl"`
	AutoUnban    bool      `json:"auto_unban,omitzero" yaml:"auto_unban"`
	AutoSuspend  bool      `json:"auto_suspend,omitzero" yaml:"auto_suspend"`

	DontNotifyOnChange bool `json:"dont_notify_on_change,omitzero" yaml:"dont_notify_on_change"`

	InRoom bool `json:"-" yaml:"-"`
}

type WatchedListsEventContent struct {
	Lists []WatchedPolicyList `json:"lists"`
}

type ProtectedRoomsEventContent struct {
	Rooms       []id.RoomID               `json:"rooms"`
	Protections map[string]jsontext.Value `json:"protections,omitempty"`

	// TODO make this less hacky
	SkipACL                      []id.RoomID `json:"skip_acl"`
	ObfuscateBans                bool        `json:"obfuscate_bans,omitzero"`
	PolicyServerNotificationRoom id.RoomID   `json:"policy_server_notification_room,omitempty"`
}

func init() {
	event.TypeMap[StateWatchedLists] = reflect.TypeFor[WatchedListsEventContent]()
	event.TypeMap[StateProtectedRooms] = reflect.TypeFor[ProtectedRoomsEventContent]()
}
