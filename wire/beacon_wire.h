// beacon_wire: the exact byte layout of every beacon message (PROTOCOL.md).
//
// Shared by the server and the clients (frontends-common uses this repo as a
// submodule), so it depends on nothing: no SDL, no sockets, no crypto.
//
// Every message type has ONE fixed size. beacon_decode() accepts a packet
// only when its size is exactly the size of its type and every field rule
// holds (magic, version, reserved and padding bytes zero, counts in range,
// ids non-zero, ports non-zero). It never takes a length from the wire.
// beacon_encode() checks the same rules, so for any packet decode accepts,
// encode gives back the same bytes (the fuzzer checks this).

#pragma once

#include <cstddef>
#include <cstdint>

constexpr uint8_t BEACON_VERSION = 1;
constexpr uint32_t BEACON_HEADER_SIZE = 8;
constexpr uint32_t BEACON_ID_SIZE = 16;
constexpr uint32_t BEACON_COOKIE_SIZE = 16;
constexpr uint32_t BEACON_ADDRESS_SIZE = 20;
constexpr uint32_t BEACON_MAX_IDS = 8;

// Total sizes, header included.
constexpr uint32_t BEACON_SIZE_BIND = 36;
constexpr uint32_t BEACON_SIZE_BOUND = 36;
constexpr uint32_t BEACON_SIZE_REGISTER = 164;
constexpr uint32_t BEACON_SIZE_COOKIE = 32;
constexpr uint32_t BEACON_SIZE_REGISTERED = 36;
constexpr uint32_t BEACON_SIZE_MEET = 52;
constexpr uint32_t BEACON_SIZE_INTRO = 52;
constexpr uint32_t BEACON_SIZE_NOT_FOUND = 32;
constexpr uint32_t BEACON_SIZE_PUNCH = 32;
constexpr uint32_t BEACON_SIZE_PRESENCE = 148;
constexpr uint32_t BEACON_SIZE_PRESENT = 20;
constexpr uint32_t BEACON_MAX_MESSAGE_SIZE = 164;

// Anti-amplification (PROTOCOL.md): a reply is never larger than its request.
static_assert(BEACON_SIZE_BOUND <= BEACON_SIZE_BIND, "BOUND must not be larger than BIND");
static_assert(BEACON_SIZE_COOKIE <= BEACON_SIZE_REGISTER, "COOKIE must not be larger than REGISTER");
static_assert(BEACON_SIZE_REGISTERED <= BEACON_SIZE_REGISTER, "REGISTERED must not be larger than REGISTER");
static_assert(BEACON_SIZE_INTRO <= BEACON_SIZE_MEET, "INTRO must not be larger than MEET");
static_assert(BEACON_SIZE_NOT_FOUND <= BEACON_SIZE_MEET, "NOT_FOUND must not be larger than MEET");
static_assert(BEACON_SIZE_PRESENT <= BEACON_SIZE_PRESENCE, "PRESENT must not be larger than PRESENCE");

enum class BeaconType : uint8_t
{
    BIND = 1,
    BOUND = 2,
    REGISTER = 3,
    COOKIE = 4,
    REGISTERED_REPLY = 5,   // REGISTERED in PROTOCOL.md (Windows headers define REGISTERED)
    MEET = 6,
    INTRO = 7,
    NOT_FOUND = 8,
    PUNCH = 9,
    PRESENCE = 10,   // c->s: which of these meeting ids are registered now? (online / offline in lists)
    PRESENT = 11,    // s->c: one bit per id asked
};

// An address as the protocol carries it: IPv6 bytes in network order (IPv4 as
// ::ffff:a.b.c.d) and the port as a number.
struct BeaconAddress
{
    uint8_t ip[16] = {};
    uint16_t port = 0;
};

struct BeaconId
{
    uint8_t bytes[BEACON_ID_SIZE] = {};
};

// One struct for every type; each type uses the fields its row in PROTOCOL.md
// lists and leaves the others zero (decode zeroes them).
struct BeaconMessage
{
    BeaconType type = BeaconType::BIND;
    uint64_t nonce = 0;                            // every type
    uint8_t cookie[BEACON_COOKIE_SIZE] = {};   // REGISTER, COOKIE, REGISTERED
    uint8_t id_count = 0;                          // REGISTER, PRESENCE: count (1-8); REGISTERED: accepted (0-8)
    uint8_t present = 0;                           // PRESENT: bit i = ids[i] of the PRESENCE is registered
    uint16_t ttl_seconds = 0;                      // REGISTERED
    BeaconId ids[BEACON_MAX_IDS] = {};     // REGISTER, PRESENCE: ids[0, count); MEET, INTRO, NOT_FOUND, PUNCH: ids[0]
    BeaconAddress address = {};                // BOUND, INTRO
};

// The exact total size of a type, or 0 for a value that isn't a type.
uint32_t beacon_message_size(uint8_t type);

// True if `data` is exactly one valid message; fills `out` (all unused fields zero).
bool beacon_decode(const uint8_t* data, size_t size, BeaconMessage* out);

// Writes `message` into `out`. Returns the bytes written, or 0 if the message
// breaks a field rule or `capacity` is too small (nothing useful is written then).
uint32_t beacon_encode(const BeaconMessage* message, uint8_t* out, size_t capacity);

// ---------------------------------------------------------------------------
// Signaling (WebRTC), over the WebSocket listener (PROTOCOL.md, "Signaling").
// Each message is one binary WebSocket message with the same 8-byte header
// ("MTBC", version, type, two zero bytes) and its own type numbers (16 and
// up, so a UDP packet with one of them, or the reverse, never decodes). Every
// type has one fixed size except SIGNAL, whose blob is 1-4096 opaque bytes
// (GUEST_SIGNAL and PING_SIGNAL: 1-4092): its length is what the WebSocket
// message has left, never a field.
// ---------------------------------------------------------------------------

constexpr uint32_t BEACON_SIGNALING_TYPE_OFFSET = 5;    // in the header
constexpr uint32_t BEACON_SIGNALING_MAX_BLOB = 4096;
constexpr uint32_t BEACON_SIGNALING_SIZE_JOIN = 28;
constexpr uint32_t BEACON_SIGNALING_SIZE_JOINED = 28;
constexpr uint32_t BEACON_SIGNALING_SIZE_REFUSED = 28;
// LEAVE, PEER_JOINED, LEFT, NOT_FOUND: the header and the room.
constexpr uint32_t BEACON_SIGNALING_SIZE_ROOM = 24;
constexpr uint32_t BEACON_SIGNALING_SIGNAL_HEADER = 24;
constexpr uint32_t BEACON_SIGNALING_MAX_SIZE = BEACON_SIGNALING_SIGNAL_HEADER + BEACON_SIGNALING_MAX_BLOB;
// Guest rooms (guest links): GUEST_JOINED / GUEST_LEFT carry the guest's
// index after the room; GUEST_SIGNAL's blob starts after the index and three
// zero bytes, so its blob is 4 bytes shorter than SIGNAL's at most (a guest's
// SIGNAL becomes the host's GUEST_SIGNAL, and the other way round).
constexpr uint32_t BEACON_SIGNALING_SIZE_GUEST = 28;
constexpr uint32_t BEACON_SIGNALING_GUEST_SIGNAL_HEADER = 28;
constexpr uint32_t BEACON_SIGNALING_MAX_GUEST_BLOB = BEACON_SIGNALING_MAX_SIZE - BEACON_SIGNALING_GUEST_SIGNAL_HEADER;
constexpr uint32_t BEACON_SIGNALING_MAX_GUESTS = 8;     // guests in one guest room
// Public rooms (PROTOCOL.md, "Public rooms"): PUBLISH carries the owner key
// and the room info (BeaconRoomInfo, below); PING_SIGNAL is GUEST_SIGNAL for
// a visitor that only measures the latency, with places of its own.
constexpr uint32_t BEACON_OWNER_KEY_SIZE = 32;
constexpr uint32_t BEACON_ROOM_INFO_SIZE = 504;
constexpr uint32_t BEACON_ROOM_MAX_NAME = 32;           // bytes of UTF-8
constexpr uint32_t BEACON_SIGNALING_SIZE_PUBLISH = 24 + BEACON_OWNER_KEY_SIZE + BEACON_ROOM_INFO_SIZE;
constexpr uint32_t BEACON_SIGNALING_SIZE_PUBLISHED = 24 + BEACON_ROOM_MAX_NAME;
constexpr uint32_t BEACON_SIGNALING_MAX_PINGS = 4;      // pings at once in one public room
constexpr uint32_t BEACON_PING_MESSAGE_SIZE = 8;        // on the ping's data channel (the peers' own)
constexpr uint32_t BEACON_PING_MAX_MESSAGES = 5;

enum class BeaconSignalingType : uint8_t
{
    JOIN = 16,          // c->s: room, role
    JOINED = 17,        // s->c: room, whether the other side is there
    LEAVE = 18,         // c->s: room
    PEER_JOINED = 19,   // s->c: room (the other side arrived)
    LEFT = 20,          // s->c: room (the other side left, or this socket was replaced)
    SIGNAL = 21,        // both: room, blob (passed to the other side as is)
    NOT_FOUND = 22,     // s->c: room (a SIGNAL with no one on the other side)
    REFUSED = 23,       // s->c: room, reason (a JOIN over a limit)
    GUEST_JOINED = 24,  // s->c: room, guest (to a guest room's host)
    GUEST_LEFT = 25,    // s->c: room, guest (to a guest room's host)
    GUEST_SIGNAL = 26,  // both, host only: room, guest, blob (to / from that guest)
    PUBLISH = 27,       // c->s: room, owner key, room info (opens, lists and refreshes a public room)
    PUBLISHED = 28,     // s->c: room, the name the server gave it
    PING_SIGNAL = 29,   // both, host only: room, ping place, blob (to / from that ping)
};

enum class BeaconRole : uint8_t
{
    HOST = 1,
    CLIENT = 2,
    GUEST_HOST = 3,     // a guest room's host: one, with up to BEACON_SIGNALING_MAX_GUESTS guests
    GUEST = 4,          // a guest: the room must have its host already
    PING = 5,           // measures the latency to a public room's host, takes no guest's place
};

enum class BeaconRefusal : uint8_t
{
    ROOMS_PER_CONNECTION = 1,   // this socket is in too many rooms
    ROOMS_FULL = 2,             // the server's room table is full
    GUESTS_FULL = 3,            // the guest room has BEACON_SIGNALING_MAX_GUESTS guests (or MAX_PINGS pings)
    ROOM_KIND = 4,              // a guest role on a plain room, or the other way round
    GUEST_RATE = 5,             // too often: guest JOINs, pings, PUBLISHes or rooms opened
    PUBLIC_FULL = 6,            // PUBLISH: the public list is full
    PUBLIC_PER_SOURCE = 7,      // PUBLISH: too many public rooms from this address
    PUBLIC_TEXT = 8,            // PUBLISH: a text isn't allowed (beacon_room_text_allowed)
};

struct BeaconSignalingMessage
{
    BeaconSignalingType type = BeaconSignalingType::JOIN;
    BeaconId room = {};                 // every type; never zero
    BeaconRole role = BeaconRole::HOST; // JOIN
    uint8_t peer_present = 0;           // JOINED: 0 or 1
    uint8_t guest = 0;                  // GUEST_JOINED, GUEST_LEFT, GUEST_SIGNAL: 0 to BEACON_SIGNALING_MAX_GUESTS - 1
    uint8_t ping = 0;                   // PING_SIGNAL: 0 to BEACON_SIGNALING_MAX_PINGS - 1
    BeaconRefusal reason = BeaconRefusal::ROOMS_PER_CONNECTION;  // REFUSED
    const uint8_t* blob = nullptr;      // SIGNAL, GUEST_SIGNAL, PING_SIGNAL: points into the decoded data
    uint32_t blob_size = 0;             // SIGNAL: 1-4096; GUEST_SIGNAL, PING_SIGNAL: 1-4092
    const uint8_t* owner_key = nullptr; // PUBLISH: BEACON_OWNER_KEY_SIZE bytes, in the decoded data
    const uint8_t* room_info = nullptr; // PUBLISH: BEACON_ROOM_INFO_SIZE bytes that beacon_room_info_decode accepts
    char name[BEACON_ROOM_MAX_NAME + 1] = {};   // PUBLISHED
};

// True if `data` is exactly one valid signaling message (fields as above,
// padding zero). For SIGNAL, `out->blob` points into `data`.
bool beacon_signaling_decode(const uint8_t* data, size_t size, BeaconSignalingMessage* out);

// Writes `message` into `out` (a SIGNAL's blob must not overlap `out`).
// Returns the bytes written, or 0 if it breaks a field rule or doesn't fit.
uint32_t beacon_signaling_encode(const BeaconSignalingMessage* message, uint8_t* out, size_t capacity);

// ---------------------------------------------------------------------------
// Public rooms (PROTOCOL.md, "Public rooms"): what a room shows, and the list
// (GET /netplay/rooms). Strangers write these: every text is checked here, on
// both sides, and must still be shown as plain text.
// ---------------------------------------------------------------------------

constexpr uint8_t BEACON_SEATS_MAX = 16;                // per kind of seat
constexpr uint32_t BEACON_LINK_ROOM_SIZE = 13;          // a link's room, base32 characters
constexpr uint32_t BEACON_LINK_TOKEN_SIZE = 26;         // a link's token
constexpr uint32_t BEACON_ROOM_LIST_HEAD_SIZE = 16;
constexpr uint32_t BEACON_ROOM_RECORD_SIZE = 96 + BEACON_ROOM_INFO_SIZE;
constexpr uint32_t BEACON_ROOM_RECORD_MAX_SIZE = 2048;  // a later server's records, with fields added at the end
constexpr uint32_t BEACON_ROOM_LIST_MAX_COUNT = 256;    // what a reader takes
constexpr uint32_t BEACON_ROOM_LIST_MAX_SIZE =
    BEACON_ROOM_LIST_HEAD_SIZE + BEACON_ROOM_LIST_MAX_COUNT * BEACON_ROOM_RECORD_MAX_SIZE;

enum class BeaconRoomMode : uint8_t
{
    STREAM = 0,     // guests join with piccoletto
    LINK = 1,       // guests join with piccolo
    ROLLBACK = 2,   // guests join with piccolo
    LINK_CABLE = 3, // guests join with piccolo
};

// Texts are UTF-8 or ASCII as PROTOCOL.md's table says, and NUL-terminated here.
struct BeaconRoomInfo
{
    BeaconRoomMode mode = BeaconRoomMode::STREAM;
    uint8_t players_in = 0;             // guests only, in every mode: the host has no seat
    uint8_t player_seats = 0;
    uint8_t spectators_in = 0;
    uint8_t spectator_seats = 0;
    char title[64 + 1] = {};            // the game, never empty
    char system[32 + 1] = {};
    char core_name[64 + 1] = {};        // never empty
    char core_version[64 + 1] = {};
    char core_build[64 + 1] = {};       // lowercase hex digits
    char core_id[32 + 1] = {};          // the core's file name without _libretro
    char game_id[48 + 1] = {};          // which game exactly ("crc32:89abcdef-1048576"), never empty for ROLLBACK and LINK_CABLE
    char group[32 + 1] = {};            // LINK and LINK_CABLE between different games: the compatibility group
    char protocol[32 + 1] = {};         // what both cores must agree on, "" = the core version
    uint8_t host_check[32] = {};        // tells a guest that it met the listed host
    uint8_t extra[32] = {};             // zero for now
};

// False unless every field rule holds (`data`: BEACON_ROOM_INFO_SIZE bytes).
// Decoding and encoding again gives the same bytes.
bool beacon_room_info_decode(const uint8_t* data, BeaconRoomInfo* out);
bool beacon_room_info_encode(const BeaconRoomInfo* info, uint8_t* out);

// The next character of UTF-8 `text`: its bytes, or 0 if it isn't valid
// (overlongs, surrogates and anything past U+10FFFF aren't).
size_t beacon_utf8_next(const uint8_t* text, size_t size, uint32_t* code);
// Valid UTF-8 with no control characters (C0, DEL, C1).
bool beacon_text_valid(const uint8_t* text, size_t size);
// What a public room's text may not say, even if it's valid: characters that
// are invisible or turn the text around, piled up accents, a blank at either
// end, addresses ("://", "www.", "example.com/x"). "" is allowed.
bool beacon_room_text_allowed(const char* text);
// Every text of `info` that people see is allowed.
bool beacon_room_info_allowed(const BeaconRoomInfo* info);

struct BeaconRoomRecord
{
    char room[BEACON_LINK_ROOM_SIZE + 1] = {};
    char token[BEACON_LINK_TOKEN_SIZE + 1] = {};
    BeaconId meeting = {};
    char name[BEACON_ROOM_MAX_NAME + 1] = {};
    uint32_t open_seconds = 0;
    BeaconRoomInfo info = {};
};

// A list as it came. `records` points into the data given to beacon_room_list_open.
struct BeaconRoomList
{
    const uint8_t* records = nullptr;
    uint32_t record_size = 0;
    uint32_t count = 0;
};

// False if `data` isn't exactly one list.
bool beacon_room_list_open(const uint8_t* data, size_t size, BeaconRoomList* out);
// Record `index`. False if it breaks a rule: skip it, the others are still good.
bool beacon_room_list_get(const BeaconRoomList* list, uint32_t index, BeaconRoomRecord* out);
// The server's side: BEACON_ROOM_LIST_HEAD_SIZE and BEACON_ROOM_RECORD_SIZE
// bytes. False if a field breaks a rule.
bool beacon_room_list_encode_head(uint32_t count, uint8_t* out);
bool beacon_room_list_encode_record(const BeaconRoomRecord* record, uint8_t* out);

// Small helpers for both sides.
bool beacon_id_is_zero(const BeaconId* id);
bool beacon_id_equal(const BeaconId* a, const BeaconId* b);
bool beacon_address_equal(const BeaconAddress* a, const BeaconAddress* b);
bool beacon_address_is_ipv4(const BeaconAddress* address);
