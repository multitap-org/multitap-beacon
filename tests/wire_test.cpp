// Wire format: round trips for every type, one golden packet, and the rejects
// (sizes, header, padding, field rules); public rooms: the room info, the texts
// strangers may send, PUBLISH / PUBLISHED / PING_SIGNAL and the list.

#include "beacon_wire.h"

#include <cstdio>
#include <cstring>

static uint32_t g_failures = 0;

static void check(bool ok, const char* what)
{
    if (!ok)
    {
        fprintf(stderr, "FAIL: %s\n", what);
        g_failures++;
    }
}

static BeaconId make_id(uint8_t seed)
{
    BeaconId id;
    for (uint32_t i = 0; i < BEACON_ID_SIZE; i++)
    {
        id.bytes[i] = static_cast<uint8_t>(seed + i);
    }
    return id;
}

static BeaconAddress make_address(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint16_t port)
{
    BeaconAddress address;
    address.ip[10] = 0xff;
    address.ip[11] = 0xff;
    address.ip[12] = a;
    address.ip[13] = b;
    address.ip[14] = c;
    address.ip[15] = d;
    address.port = port;
    return address;
}

// One valid message of each type.
static uint32_t sample_messages(BeaconMessage* out)
{
    uint32_t n = 0;
    BeaconMessage m;

    m = BeaconMessage{};
    m.type = BeaconType::BIND;
    m.nonce = 0x0102030405060708ull;
    out[n++] = m;

    m = BeaconMessage{};
    m.type = BeaconType::BOUND;
    m.nonce = 0xfffffffffffffffeull;
    m.address = make_address(203, 0, 113, 7, 40000);
    out[n++] = m;

    m = BeaconMessage{};
    m.type = BeaconType::REGISTER;
    m.nonce = 42;
    m.id_count = 3;
    for (uint32_t i = 0; i < 16; i++)
    {
        m.cookie[i] = static_cast<uint8_t>(0xa0 + i);
    }
    m.ids[0] = make_id(1);
    m.ids[1] = make_id(50);
    m.ids[2] = make_id(100);
    out[n++] = m;

    m = BeaconMessage{};
    m.type = BeaconType::REGISTER;
    m.nonce = 43;
    m.id_count = 8;
    for (uint32_t i = 0; i < 8; i++)
    {
        m.ids[i] = make_id(static_cast<uint8_t>(10 * i + 1));
    }
    out[n++] = m;

    m = BeaconMessage{};
    m.type = BeaconType::COOKIE;
    m.nonce = 7;
    m.cookie[0] = 1;
    m.cookie[15] = 2;
    out[n++] = m;

    m = BeaconMessage{};
    m.type = BeaconType::REGISTERED_REPLY;
    m.nonce = 8;
    m.cookie[3] = 9;
    m.id_count = 0;
    m.ttl_seconds = 60;
    out[n++] = m;

    m = BeaconMessage{};
    m.type = BeaconType::MEET;
    m.nonce = 9;
    m.ids[0] = make_id(200);
    out[n++] = m;

    m = BeaconMessage{};
    m.type = BeaconType::INTRO;
    m.nonce = 10;
    m.ids[0] = make_id(201);
    m.address.ip[0] = 0x20;
    m.address.ip[1] = 0x01;
    m.address.ip[15] = 0x05;
    m.address.port = 55430;
    out[n++] = m;

    m = BeaconMessage{};
    m.type = BeaconType::NOT_FOUND;
    m.nonce = 11;
    m.ids[0] = make_id(202);
    out[n++] = m;

    m = BeaconMessage{};
    m.type = BeaconType::PUNCH;
    m.nonce = 12;
    m.ids[0] = make_id(203);
    out[n++] = m;

    m = BeaconMessage{};
    m.type = BeaconType::PRESENCE;
    m.nonce = 13;
    m.id_count = 3;
    m.ids[0] = make_id(210);
    m.ids[1] = make_id(211);
    m.ids[2] = make_id(212);
    out[n++] = m;

    m = BeaconMessage{};
    m.type = BeaconType::PRESENT;
    m.nonce = 14;
    m.present = 0x05;
    out[n++] = m;
    return n;
}

static bool messages_equal(const BeaconMessage* a, const BeaconMessage* b)
{
    if (a->type != b->type || a->nonce != b->nonce || a->id_count != b->id_count || a->ttl_seconds != b->ttl_seconds ||
        a->present != b->present ||
        memcmp(a->cookie, b->cookie, sizeof(a->cookie)) != 0 || !beacon_address_equal(&a->address, &b->address))
    {
        return false;
    }
    for (uint32_t i = 0; i < BEACON_MAX_IDS; i++)
    {
        if (!beacon_id_equal(&a->ids[i], &b->ids[i]))
        {
            return false;
        }
    }
    return true;
}

static void test_round_trips()
{
    BeaconMessage samples[16];
    uint32_t count = sample_messages(samples);
    for (uint32_t i = 0; i < count; i++)
    {
        uint8_t packet[BEACON_MAX_MESSAGE_SIZE + 8];
        uint32_t size = beacon_encode(&samples[i], packet, sizeof(packet));
        check(size == beacon_message_size(static_cast<uint8_t>(samples[i].type)), "encode gives the type's size");
        BeaconMessage decoded;
        check(beacon_decode(packet, size, &decoded), "decode accepts what encode wrote");
        check(messages_equal(&samples[i], &decoded), "round trip keeps every field");

        // One byte more or less is never a message.
        check(!beacon_decode(packet, size - 1, &decoded), "one byte short is refused");
        packet[size] = 0;
        check(!beacon_decode(packet, size + 1, &decoded), "one byte long is refused");

        // Too small a buffer: nothing encoded.
        check(beacon_encode(&samples[i], packet, size - 1) == 0, "encode refuses a small buffer");
    }
}

static void test_golden()
{
    // A BIND written out by hand from PROTOCOL.md, so a client written from
    // the spec alone can check itself against the same bytes.
    static constexpr uint8_t BIND[36] = {'M', 'T', 'B', 'C', 1, 1, 0, 0, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01};
    BeaconMessage m;
    check(beacon_decode(BIND, sizeof(BIND), &m), "golden BIND decodes");
    check(m.type == BeaconType::BIND && m.nonce == 0x0102030405060708ull, "golden BIND fields");

    // A BOUND for 203.0.113.7:40000 (0x9c40, little-endian on the wire).
    static constexpr uint8_t BOUND[36] = {'M', 'T', 'B', 'C', 1, 2, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
                                          0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 203, 0, 113, 7,
                                          0x40, 0x9c, 0, 0};
    check(beacon_decode(BOUND, sizeof(BOUND), &m), "golden BOUND decodes");
    check(m.address.port == 40000 && m.address.ip[12] == 203 && beacon_address_is_ipv4(&m.address),
          "golden BOUND address");
    uint8_t again[36];
    check(beacon_encode(&m, again, sizeof(again)) == 36 && memcmp(again, BOUND, 36) == 0,
          "golden BOUND encodes to the same bytes");
}

static void test_header_rejects()
{
    BeaconMessage m = {};
    m.type = BeaconType::BIND;
    uint8_t packet[64];
    uint32_t size = beacon_encode(&m, packet, sizeof(packet));
    BeaconMessage decoded;

    uint8_t bad[64];
    memcpy(bad, packet, size);
    bad[0] = 'X';
    check(!beacon_decode(bad, size, &decoded), "wrong magic is refused");
    memcpy(bad, packet, size);
    bad[4] = 2;
    check(!beacon_decode(bad, size, &decoded), "wrong version is refused");
    memcpy(bad, packet, size);
    bad[6] = 1;
    check(!beacon_decode(bad, size, &decoded), "reserved byte 6 must be zero");
    memcpy(bad, packet, size);
    bad[7] = 0x80;
    check(!beacon_decode(bad, size, &decoded), "reserved byte 7 must be zero");
    for (uint32_t type = 0; type < 256; type++)
    {
        memcpy(bad, packet, size);
        bad[5] = static_cast<uint8_t>(type);
        bool known = type >= 1 && type <= 11;
        if (!known)
        {
            check(!beacon_decode(bad, size, &decoded), "unknown type is refused");
            check(beacon_message_size(static_cast<uint8_t>(type)) == 0, "unknown type has no size");
        }
    }
    check(!beacon_decode(packet, 0, &decoded), "empty packet is refused");
    check(!beacon_decode(nullptr, 36, &decoded), "null packet is refused");
    check(!beacon_decode(packet, 7, &decoded), "half a header is refused");
    memcpy(bad, packet, size);
    bad[5] = static_cast<uint8_t>(BeaconType::REGISTER);
    check(!beacon_decode(bad, size, &decoded), "a BIND-sized REGISTER is refused");
}

static void test_padding_rejects()
{
    BeaconMessage samples[16];
    uint32_t count = sample_messages(samples);
    // Every byte that must be zero, per type, as offsets from PROTOCOL.md.
    for (uint32_t i = 0; i < count; i++)
    {
        uint8_t packet[BEACON_MAX_MESSAGE_SIZE];
        uint32_t size = beacon_encode(&samples[i], packet, sizeof(packet));
        uint32_t zero_from = 0;
        uint32_t zero_to = 0;
        switch (samples[i].type)
        {
            case BeaconType::BIND:
                zero_from = 16;
                zero_to = 36;
                break;
            case BeaconType::BOUND:
                zero_from = 34;
                zero_to = 36;
                break;
            case BeaconType::REGISTER:
                zero_from = 33;
                zero_to = 36;
                break;
            case BeaconType::REGISTERED_REPLY:
                zero_from = 33;
                zero_to = 34;
                break;
            case BeaconType::MEET:
                zero_from = 32;
                zero_to = 52;
                break;
            case BeaconType::INTRO:
                zero_from = 50;
                zero_to = 52;
                break;
            case BeaconType::PRESENCE:
                zero_from = 17;
                zero_to = 20;
                break;
            case BeaconType::PRESENT:
                zero_from = 17;
                zero_to = 20;
                break;
            default:
                break;
        }
        for (uint32_t at = zero_from; at < zero_to; at++)
        {
            uint8_t bad[BEACON_MAX_MESSAGE_SIZE];
            memcpy(bad, packet, size);
            bad[at] = 1;
            BeaconMessage decoded;
            check(!beacon_decode(bad, size, &decoded), "a non-zero padding byte is refused");
        }
    }
}

static void test_field_rejects()
{
    BeaconMessage decoded;
    uint8_t packet[BEACON_MAX_MESSAGE_SIZE];

    BeaconMessage reg = {};
    reg.type = BeaconType::REGISTER;
    reg.id_count = 2;
    reg.ids[0] = make_id(1);
    reg.ids[1] = make_id(2);
    uint32_t size = beacon_encode(&reg, packet, sizeof(packet));
    check(size == BEACON_SIZE_REGISTER, "REGISTER encodes");

    uint8_t bad[BEACON_MAX_MESSAGE_SIZE];
    memcpy(bad, packet, size);
    bad[32] = 0;
    check(!beacon_decode(bad, size, &decoded), "REGISTER count 0 is refused");
    memcpy(bad, packet, size);
    bad[32] = 9;
    check(!beacon_decode(bad, size, &decoded), "REGISTER count 9 is refused");
    memcpy(bad, packet, size);
    bad[36 + 2 * 16 + 5] = 1;
    check(!beacon_decode(bad, size, &decoded), "an id after count must be zero");
    memcpy(bad, packet, size);
    memset(bad + 36 + 16, 0, 16);
    check(!beacon_decode(bad, size, &decoded), "an id before count must not be zero");
    memcpy(bad, packet, size);
    bad[32] = 3;
    check(!beacon_decode(bad, size, &decoded), "count 3 with two ids is refused");

    reg.id_count = 0;
    check(beacon_encode(&reg, packet, sizeof(packet)) == 0, "encode refuses REGISTER count 0");
    reg.id_count = 9;
    check(beacon_encode(&reg, packet, sizeof(packet)) == 0, "encode refuses REGISTER count 9");
    reg.id_count = 3;
    check(beacon_encode(&reg, packet, sizeof(packet)) == 0, "encode refuses a zero id within count");

    BeaconMessage registered = {};
    registered.type = BeaconType::REGISTERED_REPLY;
    registered.id_count = 8;
    size = beacon_encode(&registered, packet, sizeof(packet));
    check(size == BEACON_SIZE_REGISTERED, "REGISTERED accepted 8 encodes");
    packet[32] = 9;
    check(!beacon_decode(packet, size, &decoded), "REGISTERED accepted 9 is refused");

    BeaconMessage meet = {};
    meet.type = BeaconType::MEET;
    check(beacon_encode(&meet, packet, sizeof(packet)) == 0, "encode refuses a zero meeting id");
    meet.ids[0] = make_id(3);
    size = beacon_encode(&meet, packet, sizeof(packet));
    memset(packet + 16, 0, 16);
    check(!beacon_decode(packet, size, &decoded), "a zero meeting id is refused");

    BeaconMessage intro = {};
    intro.type = BeaconType::INTRO;
    intro.ids[0] = make_id(4);
    intro.address = make_address(1, 2, 3, 4, 0);
    check(beacon_encode(&intro, packet, sizeof(packet)) == 0, "encode refuses port 0");
    intro.address.port = 1;
    size = beacon_encode(&intro, packet, sizeof(packet));
    packet[48] = 0;
    packet[49] = 0;
    check(!beacon_decode(packet, size, &decoded), "an INTRO with port 0 is refused");

    BeaconMessage bound = {};
    bound.type = BeaconType::BOUND;
    check(beacon_encode(&bound, packet, sizeof(packet)) == 0, "encode refuses a BOUND with port 0");

    BeaconMessage odd = {};
    odd.type = static_cast<BeaconType>(77);
    check(beacon_encode(&odd, packet, sizeof(packet)) == 0, "encode refuses an unknown type");
}

// Signaling messages: round trips, golden bytes, every reject.
static void test_signaling()
{
    BeaconSignalingMessage m;
    BeaconSignalingMessage d;
    uint8_t out[BEACON_SIGNALING_MAX_SIZE + 8];
    for (uint32_t i = 0; i < BEACON_ID_SIZE; i++)
    {
        m.room.bytes[i] = static_cast<uint8_t>(0xa0 + i);
    }

    m.type = BeaconSignalingType::JOIN;
    m.role = BeaconRole::CLIENT;
    uint32_t size = beacon_signaling_encode(&m, out, sizeof(out));
    const uint8_t golden_join[28] = {'M', 'T', 'B', 'C', 1, 16, 0, 0, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5,
                                     0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 2, 0, 0, 0};
    check(size == 28 && memcmp(out, golden_join, 28) == 0, "JOIN golden bytes");
    check(beacon_signaling_decode(out, size, &d) && d.type == BeaconSignalingType::JOIN && d.role == BeaconRole::CLIENT &&
              beacon_id_equal(&d.room, &m.room),
          "JOIN round trip");

    const BeaconSignalingType room_only[] = {BeaconSignalingType::LEAVE, BeaconSignalingType::PEER_JOINED,
                                             BeaconSignalingType::LEFT, BeaconSignalingType::NOT_FOUND};
    for (uint32_t i = 0; i < 4; i++)
    {
        m.type = room_only[i];
        size = beacon_signaling_encode(&m, out, sizeof(out));
        check(size == BEACON_SIGNALING_SIZE_ROOM && beacon_signaling_decode(out, size, &d) && d.type == room_only[i],
              "room-only message round trip");
        check(!beacon_signaling_decode(out, size + 1, &d), "a room-only message one byte long is refused");
    }

    m.type = BeaconSignalingType::JOINED;
    m.peer_present = 1;
    size = beacon_signaling_encode(&m, out, sizeof(out));
    check(size == 28 && out[24] == 1 && beacon_signaling_decode(out, size, &d) && d.peer_present == 1, "JOINED");
    out[24] = 2;
    check(!beacon_signaling_decode(out, size, &d), "JOINED with peer_present 2 is refused");
    m.peer_present = 2;
    check(beacon_signaling_encode(&m, out, sizeof(out)) == 0, "JOINED with peer_present 2 doesn't encode");
    m.peer_present = 0;

    m.type = BeaconSignalingType::REFUSED;
    m.reason = BeaconRefusal::ROOMS_FULL;
    size = beacon_signaling_encode(&m, out, sizeof(out));
    check(size == 28 && beacon_signaling_decode(out, size, &d) && d.reason == BeaconRefusal::ROOMS_FULL, "REFUSED");
    out[24] = 9;
    check(!beacon_signaling_decode(out, size, &d), "an unknown refusal reason is refused");
    out[24] = 0;
    check(!beacon_signaling_decode(out, size, &d), "refusal reason 0 is refused");
    m.reason = BeaconRefusal::GUEST_RATE;
    size = beacon_signaling_encode(&m, out, sizeof(out));
    check(size == 28 && out[24] == 5 && beacon_signaling_decode(out, size, &d) && d.reason == BeaconRefusal::GUEST_RATE,
          "REFUSED GUEST_RATE");

    // Guest rooms: GUEST_JOINED / GUEST_LEFT carry the guest's index.
    const BeaconSignalingType guest_types[] = {BeaconSignalingType::GUEST_JOINED, BeaconSignalingType::GUEST_LEFT};
    for (uint32_t i = 0; i < 2; i++)
    {
        m.type = guest_types[i];
        m.guest = 7;
        size = beacon_signaling_encode(&m, out, sizeof(out));
        check(size == BEACON_SIGNALING_SIZE_GUEST && out[5] == 24 + i && out[24] == 7 &&
                  beacon_signaling_decode(out, size, &d) && d.type == guest_types[i] && d.guest == 7,
              "GUEST_JOINED / GUEST_LEFT round trip");
        out[24] = BEACON_SIGNALING_MAX_GUESTS;
        check(!beacon_signaling_decode(out, size, &d), "a guest index past the last is refused");
        out[24] = 7;
        out[26] = 1;
        check(!beacon_signaling_decode(out, size, &d), "guest padding must be zero");
        m.guest = BEACON_SIGNALING_MAX_GUESTS;
        check(beacon_signaling_encode(&m, out, sizeof(out)) == 0, "a guest index past the last doesn't encode");
    }
    m.guest = 0;

    // SIGNAL: 1-4096 opaque bytes, the length from the message.
    uint8_t blob[BEACON_SIGNALING_MAX_BLOB + 1];
    for (uint32_t i = 0; i < sizeof(blob); i++)
    {
        blob[i] = static_cast<uint8_t>(i * 13);
    }
    m.type = BeaconSignalingType::SIGNAL;
    m.blob = blob;
    const uint32_t blob_sizes[] = {1, 100, BEACON_SIGNALING_MAX_BLOB};
    for (uint32_t i = 0; i < 3; i++)
    {
        m.blob_size = blob_sizes[i];
        size = beacon_signaling_encode(&m, out, sizeof(out));
        check(size == 24 + blob_sizes[i] && beacon_signaling_decode(out, size, &d) &&
                  d.blob_size == blob_sizes[i] && d.blob == out + 24 && memcmp(d.blob, blob, d.blob_size) == 0,
              "SIGNAL round trip");
    }
    m.blob_size = BEACON_SIGNALING_MAX_BLOB + 1;
    check(beacon_signaling_encode(&m, out, sizeof(out)) == 0, "a 4097-byte blob doesn't encode");
    m.blob_size = 0;
    check(beacon_signaling_encode(&m, out, sizeof(out)) == 0, "an empty blob doesn't encode");
    m.blob_size = 10;
    check(beacon_signaling_encode(&m, out, 33) == 0, "SIGNAL that doesn't fit");
    size = beacon_signaling_encode(&m, out, sizeof(out));
    check(!beacon_signaling_decode(out, 24, &d), "SIGNAL without a blob is refused");
    memset(out + size, 0, BEACON_SIGNALING_MAX_SIZE + 1 - size);
    check(!beacon_signaling_decode(out, BEACON_SIGNALING_MAX_SIZE + 1, &d), "SIGNAL over the limit is refused");

    // GUEST_SIGNAL: index, three zero bytes, then 1-4092 bytes (it fits one frame).
    m.type = BeaconSignalingType::GUEST_SIGNAL;
    m.guest = 3;
    const uint32_t guest_blob_sizes[] = {1, 100, BEACON_SIGNALING_MAX_GUEST_BLOB};
    for (uint32_t i = 0; i < 3; i++)
    {
        m.blob_size = guest_blob_sizes[i];
        size = beacon_signaling_encode(&m, out, sizeof(out));
        check(size == 28 + guest_blob_sizes[i] && out[24] == 3 && beacon_signaling_decode(out, size, &d) &&
                  d.guest == 3 && d.blob_size == guest_blob_sizes[i] && d.blob == out + 28 &&
                  memcmp(d.blob, blob, d.blob_size) == 0,
              "GUEST_SIGNAL round trip");
    }
    check(size == BEACON_SIGNALING_MAX_SIZE, "the largest GUEST_SIGNAL is the largest SIGNAL");
    m.blob_size = BEACON_SIGNALING_MAX_GUEST_BLOB + 1;
    check(beacon_signaling_encode(&m, out, sizeof(out)) == 0, "a GUEST_SIGNAL blob over 4092 doesn't encode");
    m.blob_size = 10;
    size = beacon_signaling_encode(&m, out, sizeof(out));
    check(!beacon_signaling_decode(out, 28, &d), "GUEST_SIGNAL without a blob is refused");
    out[25] = 1;
    check(!beacon_signaling_decode(out, size, &d), "GUEST_SIGNAL padding must be zero");
    m.guest = 0;

    // Header and field rules.
    m.type = BeaconSignalingType::JOIN;
    m.role = BeaconRole::HOST;
    size = beacon_signaling_encode(&m, out, sizeof(out));
    uint8_t bad[28];
    const uint32_t positions[] = {0, 3, 4, 6, 7, 25, 27};
    for (uint32_t i = 0; i < 7; i++)
    {
        memcpy(bad, out, 28);
        bad[positions[i]] = static_cast<uint8_t>(bad[positions[i]] ^ 0x40);
        check(!beacon_signaling_decode(bad, 28, &d), "a JOIN with a bad header or padding byte is refused");
    }
    memcpy(bad, out, 28);
    bad[24] = 5;
    check(beacon_signaling_decode(bad, 28, &d) && d.role == BeaconRole::PING, "a JOIN with role 5 is a ping");
    bad[24] = 6;
    check(!beacon_signaling_decode(bad, 28, &d), "a JOIN with role 6 is refused");
    bad[24] = 0;
    check(!beacon_signaling_decode(bad, 28, &d), "a JOIN with role 0 is refused");
    bad[24] = 4;
    check(beacon_signaling_decode(bad, 28, &d) && d.role == BeaconRole::GUEST, "a JOIN with role 4 is a guest");
    memcpy(bad, out, 28);
    memset(bad + 8, 0, 16);
    check(!beacon_signaling_decode(bad, 28, &d), "a zero room is refused");
    memcpy(bad, out, 28);
    bad[5] = 9;   // PUNCH: a UDP type
    check(!beacon_signaling_decode(bad, 28, &d), "a UDP type doesn't decode as signaling");
    BeaconMessage udp;
    bad[5] = 16;
    check(!beacon_decode(bad, 28, &udp), "a signaling type doesn't decode as UDP");
    m.room = BeaconId{};
    check(beacon_signaling_encode(&m, out, sizeof(out)) == 0, "a zero room doesn't encode");
}

// ---------------------------------------------------------------------------
// Public rooms
// ---------------------------------------------------------------------------

static BeaconRoomInfo sample_info()
{
    BeaconRoomInfo info;
    info.mode = BeaconRoomMode::LINK;
    info.players_in = 1;
    info.player_seats = 2;
    info.spectator_seats = 3;
    snprintf(info.title, sizeof(info.title), "Pok\xc3\xa9mon Diamond");
    snprintf(info.system, sizeof(info.system), "Nintendo DS");
    snprintf(info.core_name, sizeof(info.core_name), "melonDS DS");
    snprintf(info.core_version, sizeof(info.core_version), "1.1.8");
    snprintf(info.core_build, sizeof(info.core_build), "0123456789abcdef");
    snprintf(info.core_id, sizeof(info.core_id), "melondsds");
    snprintf(info.game_id, sizeof(info.game_id), "crc32:89abcdef");
    snprintf(info.group, sizeof(info.group), "pokemon-gen4");
    snprintf(info.protocol, sizeof(info.protocol), "3");
    info.host_check[0] = 0x11;
    info.extra[31] = 0x22;
    return info;
}

static void test_room_info()
{
    BeaconRoomInfo info = sample_info();
    uint8_t bytes[BEACON_ROOM_INFO_SIZE];
    check(beacon_room_info_encode(&info, bytes), "a room info encodes");
    BeaconRoomInfo back;
    uint8_t again[BEACON_ROOM_INFO_SIZE];
    check(beacon_room_info_decode(bytes, &back) && back.mode == BeaconRoomMode::LINK && back.players_in == 1 &&
              back.player_seats == 2 && back.spectator_seats == 3 && strcmp(back.title, info.title) == 0 &&
              strcmp(back.group, "pokemon-gen4") == 0 && strcmp(back.protocol, "3") == 0 &&
              back.host_check[0] == 0x11 && back.extra[31] == 0x22 && beacon_room_info_encode(&back, again) &&
              memcmp(bytes, again, sizeof(bytes)) == 0,
          "and comes back the same");
    check(memcmp(bytes + 8, "Pok", 3) == 0 && memcmp(bytes + 104, "melonDS DS", 11) == 0 &&
              memcmp(bytes + 296, "melondsds", 10) == 0 && memcmp(bytes + 376, "pokemon-gen4", 13) == 0 &&
              bytes[440] == 0x11 && bytes[503] == 0x22,
          "the offsets PROTOCOL.md gives");

    struct Case
    {
        uint32_t at;
        uint8_t value;
        const char* what;
    };
    const Case cases[] = {
        {0, 4, "an unknown mode"},
        {1, 3, "more players in than seats"},
        {2, 17, "17 player seats"},
        {3, 4, "more spectators in than seats"},
        {4, 17, "17 spectator seats"},
        {5, 1, "a padding byte set"},
        {8, 0, "text after a title's end"},
        {9, 0x07, "a control character in the title"},
        {11, 0x28, "broken UTF-8 in the title"},
        {71, 'x', "a byte after the title's padding starts"},
        {104, 0, "text after a core name's end"},
        {232, 'A', "a build id with an uppercase digit"},
        {296, 'M', "an uppercase core id"},
        {297, '/', "a slash in the core id"},
        {328, 0x80, "a game id that isn't ASCII"},
        {376, 0x1f, "a control character in the group"},
        {408, 0x7f, "DEL in the protocol"},
    };
    for (const Case& c : cases)
    {
        memcpy(again, bytes, sizeof(bytes));
        again[c.at] = c.value;
        check(!beacon_room_info_decode(again, &back), c.what);
    }
    memcpy(again, bytes, sizeof(bytes));
    memset(again + 8, 0, 64);
    check(!beacon_room_info_decode(again, &back), "no title");
    memcpy(again, bytes, sizeof(bytes));
    memset(again + 1, 0, 4);
    check(!beacon_room_info_decode(again, &back), "no seat at all");
    memcpy(again, bytes, sizeof(bytes));
    memset(again + 328, 0, 48);
    check(beacon_room_info_decode(again, &back), "LINK may leave the game id out");
    again[0] = 0;
    check(beacon_room_info_decode(again, &back), "and STREAM");
    again[0] = 2;
    check(!beacon_room_info_decode(again, &back), "ROLLBACK may not");
    info.mode = BeaconRoomMode::ROLLBACK;
    check(beacon_room_info_encode(&info, again) && beacon_room_info_decode(again, &back), "ROLLBACK with a game id");
    info.game_id[0] = '\0';
    check(!beacon_room_info_encode(&info, again), "nor does it encode without one");
    info.mode = BeaconRoomMode::LINK_CABLE;
    check(!beacon_room_info_encode(&info, again), "LINK_CABLE needs a game id too");
    snprintf(info.game_id, sizeof(info.game_id), "crc32:89abcdef-1048576");
    check(beacon_room_info_encode(&info, again) && again[0] == 3 && beacon_room_info_decode(again, &back) &&
              back.mode == BeaconRoomMode::LINK_CABLE,
          "LINK_CABLE with a game id");
    memset(again + 328, 0, 48);
    check(!beacon_room_info_decode(again, &back), "LINK_CABLE without one doesn't decode");
    again[0] = 1;
    check(beacon_room_info_decode(again, &back), "the same bytes are fine for LINK");
    info = sample_info();
    memset(info.title, 'x', 64);
    check(beacon_room_info_encode(&info, bytes) && beacon_room_info_decode(bytes, &back) && strlen(back.title) == 64,
          "a title may fill its field");
}

static void test_room_texts()
{
    const char* allowed[] = {
        "",
        "Super Mario Bros.",
        "Mr.Driller 2",
        "S.O.S. / Bonus",
        "F/A-18 Interceptor",
        "Pok\xc3\xa9mon",
        "Pokemon\xcc\x81 e\xcc\x81\xcc\x82",
        "\xe3\x82\xbc\xe3\x83\xab\xe3\x83\x80\xe3\x80\x80\xe4\xbc\x9d\xe8\xaa\xac",     // an ideographic space inside
        "\xd7\xa9\xd7\x9c\xd7\x95\xd7\x9d",
        "\xf0\x9f\x8e\xae Party",
        "@everyone",     // text like any other: whoever shows it must not act on it
        "wwwest",
    };
    for (const char* text : allowed)
    {
        check(beacon_room_text_allowed(text), text);
    }
    const char* refused[] = {
        " Doom",
        "Doom ",
        "Doom\xe3\x80\x80",
        "Do\xe2\x80\x8bom",              // zero width space
        "Doom\xe2\x80\xae",              // right-to-left override
        "Doom\xe2\x81\xa6x",             // isolate
        "Do\xc2\xa0om",                  // no-break space
        "Do\xc2\xadom",                  // soft hyphen
        "\xef\xbb\xbf" "Doom",           // byte order mark
        "\xee\x80\x80",                  // private use
        "\xf3\xa0\x81\x81",              // a tag
        "\xcc\x81" "e",                  // an accent on nothing
        "e\xcc\x81\xcc\x81\xcc\x81",     // three accents
        "see https://x",
        "WWW.example.com",
        "example.com/free",
        "go to example.com/",
        "Doom\xff",
    };
    for (const char* text : refused)
    {
        check(!beacon_room_text_allowed(text), text);
    }
    BeaconRoomInfo info = sample_info();
    check(beacon_room_info_allowed(&info), "the sample's texts are allowed");
    snprintf(info.core_version, sizeof(info.core_version), "1.0 www.x");
    check(!beacon_room_info_allowed(&info), "an address in the core version isn't");
}

static void test_room_messages()
{
    BeaconRoomInfo info = sample_info();
    uint8_t info_bytes[BEACON_ROOM_INFO_SIZE];
    beacon_room_info_encode(&info, info_bytes);
    uint8_t owner[BEACON_OWNER_KEY_SIZE];
    memset(owner, 0x77, sizeof(owner));
    BeaconSignalingMessage m;
    m.type = BeaconSignalingType::PUBLISH;
    memset(m.room.bytes, 0x5a, BEACON_ID_SIZE);
    m.owner_key = owner;
    m.room_info = info_bytes;
    uint8_t out[BEACON_SIGNALING_MAX_SIZE + 8];
    uint32_t size = beacon_signaling_encode(&m, out, sizeof(out));
    BeaconSignalingMessage d;
    check(size == 560 && out[5] == 27 && beacon_signaling_decode(out, size, &d) &&
              d.type == BeaconSignalingType::PUBLISH && d.owner_key == out + 24 && d.room_info == out + 56 &&
              memcmp(d.room_info, info_bytes, sizeof(info_bytes)) == 0,
          "PUBLISH round trip");
    check(!beacon_signaling_decode(out, size - 1, &d) && !beacon_signaling_decode(out, size + 1, &d),
          "PUBLISH has one size");
    out[56] = 9;
    check(!beacon_signaling_decode(out, size, &d), "PUBLISH with a bad room info is refused");
    m.room_info = nullptr;
    check(beacon_signaling_encode(&m, out, sizeof(out)) == 0, "PUBLISH without a room info doesn't encode");

    m = BeaconSignalingMessage{};
    m.type = BeaconSignalingType::PUBLISHED;
    memset(m.room.bytes, 0x5a, BEACON_ID_SIZE);
    check(beacon_signaling_encode(&m, out, sizeof(out)) == 0, "PUBLISHED without a name doesn't encode");
    snprintf(m.name, sizeof(m.name), "Lively Lynx");
    size = beacon_signaling_encode(&m, out, sizeof(out));
    check(size == 56 && beacon_signaling_decode(out, size, &d) && strcmp(d.name, "Lively Lynx") == 0,
          "PUBLISHED round trip");
    out[55] = 'x';
    check(!beacon_signaling_decode(out, size, &d), "PUBLISHED with text after the name's end is refused");

    m = BeaconSignalingMessage{};
    m.type = BeaconSignalingType::PING_SIGNAL;
    memset(m.room.bytes, 0x5a, BEACON_ID_SIZE);
    m.ping = 3;
    m.blob = owner;
    m.blob_size = sizeof(owner);
    size = beacon_signaling_encode(&m, out, sizeof(out));
    check(size == 28 + sizeof(owner) && beacon_signaling_decode(out, size, &d) && d.ping == 3 && d.guest == 0 &&
              d.blob == out + 28 && d.blob_size == sizeof(owner),
          "PING_SIGNAL round trip");
    out[24] = 4;
    check(!beacon_signaling_decode(out, size, &d), "ping place 4 is refused");
    m.ping = 4;
    check(beacon_signaling_encode(&m, out, sizeof(out)) == 0, "ping place 4 doesn't encode");
}

static void test_room_list()
{
    BeaconRoomRecord record;
    snprintf(record.room, sizeof(record.room), "7hqelxhbgx2e3");
    snprintf(record.token, sizeof(record.token), "abcdefghijklmnopqrstuvwxyz");
    memset(record.meeting.bytes, 0x33, BEACON_ID_SIZE);
    snprintf(record.name, sizeof(record.name), "Lively Lynx");
    record.open_seconds = 0x01020304;
    record.info = sample_info();
    // Three records of a later server's size, 8 bytes longer; the second one broken.
    static constexpr uint32_t LATER = BEACON_ROOM_RECORD_SIZE + 8;
    uint8_t list[BEACON_ROOM_LIST_HEAD_SIZE + 3 * LATER] = {};
    check(beacon_room_list_encode_head(3, list), "a list's head");
    check(memcmp(list, "MTBR\x01\x00\x58\x02\x03\x00", 10) == 0, "its golden bytes: 600 bytes a record");
    list[6] = static_cast<uint8_t>(LATER & 0xff);
    for (uint32_t i = 0; i < 3; i++)
    {
        uint8_t* at = list + BEACON_ROOM_LIST_HEAD_SIZE + i * LATER;
        check(beacon_room_list_encode_record(&record, at), "a record encodes");
        memset(at + BEACON_ROOM_RECORD_SIZE, 0xee, 8);
    }
    list[BEACON_ROOM_LIST_HEAD_SIZE + LATER] = 'A';     // not base32
    BeaconRoomList open;
    BeaconRoomRecord back;
    check(beacon_room_list_open(list, sizeof(list), &open) && open.count == 3 && open.record_size == LATER,
          "a list with longer records opens");
    check(beacon_room_list_get(&open, 0, &back) && strcmp(back.room, record.room) == 0 &&
              strcmp(back.token, record.token) == 0 && beacon_id_equal(&back.meeting, &record.meeting) &&
              strcmp(back.name, "Lively Lynx") == 0 && back.open_seconds == 0x01020304 &&
              strcmp(back.info.title, record.info.title) == 0,
          "the first record");
    check(!beacon_room_list_get(&open, 1, &back), "a broken record is refused");
    check(beacon_room_list_get(&open, 2, &back), "and the one after it is still good");
    check(!beacon_room_list_get(&open, 3, &back), "past the end");
    check(!beacon_room_list_open(list, sizeof(list) - 1, &open), "a short list is refused");
    list[8] = 4;
    check(!beacon_room_list_open(list, sizeof(list), &open), "a count that doesn't match the size is refused");
    uint8_t empty[BEACON_ROOM_LIST_HEAD_SIZE];
    check(beacon_room_list_encode_head(0, empty) && beacon_room_list_open(empty, sizeof(empty), &open) &&
              open.count == 0,
          "an empty list");
    empty[4] = 2;
    check(!beacon_room_list_open(empty, sizeof(empty), &open), "version 2 is refused");
    snprintf(record.room, sizeof(record.room), "7hqelxhbgx2e");
    check(!beacon_room_list_encode_record(&record, list), "a room of 12 characters doesn't encode");
}

int main()
{
    test_round_trips();
    test_golden();
    test_header_rejects();
    test_padding_rejects();
    test_field_rejects();
    test_signaling();
    test_room_info();
    test_room_texts();
    test_room_messages();
    test_room_list();
    if (g_failures != 0)
    {
        fprintf(stderr, "%u failures\n", g_failures);
        return 1;
    }
    printf("wire: all checks passed\n");
    return 0;
}
