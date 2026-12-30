// beacon_wire: see beacon_wire.h. Offsets are the ones in PROTOCOL.md's
// message table; each type has its own pair of functions so a reader can check
// one row of the table against one pair.

#include "beacon_wire.h"

#include <cstring>

static constexpr uint8_t MAGIC[4] = {'M', 'T', 'B', 'C'};

// Offsets shared by every type.
static constexpr uint32_t OFFSET_NONCE = 8;
static constexpr uint32_t OFFSET_AFTER_NONCE = 16;  // cookie or meeting id
static constexpr uint32_t OFFSET_AFTER_16 = 32;     // what follows the cookie or id

// REGISTER
static constexpr uint32_t OFFSET_REGISTER_COUNT = 32;
static constexpr uint32_t OFFSET_REGISTER_PAD = 33;
static constexpr uint32_t OFFSET_REGISTER_IDS = 36;
// REGISTERED
static constexpr uint32_t OFFSET_REGISTERED_ACCEPTED = 32;
static constexpr uint32_t OFFSET_REGISTERED_PAD = 33;
static constexpr uint32_t OFFSET_REGISTERED_TTL = 34;

// PRESENCE / PRESENT
static constexpr uint32_t OFFSET_PRESENCE_COUNT = 16;
static constexpr uint32_t OFFSET_PRESENCE_PAD = 17;
static constexpr uint32_t OFFSET_PRESENCE_IDS = 20;
static constexpr uint32_t OFFSET_PRESENT_BITS = 16;
static constexpr uint32_t OFFSET_PRESENT_PAD = 17;
static_assert(OFFSET_PRESENCE_IDS + BEACON_MAX_IDS * BEACON_ID_SIZE == BEACON_SIZE_PRESENCE, "PRESENCE layout");
static_assert(OFFSET_PRESENT_PAD + 3 == BEACON_SIZE_PRESENT, "PRESENT layout");

static_assert(OFFSET_REGISTER_IDS + BEACON_MAX_IDS * BEACON_ID_SIZE == BEACON_SIZE_REGISTER,
              "REGISTER layout");
static_assert(OFFSET_REGISTERED_TTL + 2 == BEACON_SIZE_REGISTERED, "REGISTERED layout");
static_assert(OFFSET_AFTER_16 + BEACON_ADDRESS_SIZE == BEACON_SIZE_INTRO, "INTRO layout");
static_assert(OFFSET_AFTER_NONCE + BEACON_ADDRESS_SIZE == BEACON_SIZE_BOUND, "BOUND layout");

// ---------------------------------------------------------------------------
// Little helpers
// ---------------------------------------------------------------------------

static void write_u16(uint8_t* p, uint16_t value)
{
    p[0] = static_cast<uint8_t>(value & 0xffu);
    p[1] = static_cast<uint8_t>(value >> 8);
}

static uint16_t read_u16(const uint8_t* p)
{
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

static void write_u64(uint8_t* p, uint64_t value)
{
    for (uint32_t i = 0; i < 8; i++)
    {
        p[i] = static_cast<uint8_t>((value >> (8 * i)) & 0xffu);
    }
}

static uint64_t read_u64(const uint8_t* p)
{
    uint64_t value = 0;
    for (uint32_t i = 0; i < 8; i++)
    {
        value |= static_cast<uint64_t>(p[i]) << (8 * i);
    }
    return value;
}

static bool all_zero(const uint8_t* p, uint32_t size)
{
    uint8_t bits = 0;
    for (uint32_t i = 0; i < size; i++)
    {
        bits = static_cast<uint8_t>(bits | p[i]);
    }
    return bits == 0;
}

// An address is valid on the wire when its port isn't 0 (padding is checked by the reader).
static bool address_valid(const BeaconAddress* address)
{
    return address->port != 0;
}

static void write_address(uint8_t* p, const BeaconAddress* address)
{
    memcpy(p, address->ip, 16);
    write_u16(p + 16, address->port);
    p[18] = 0;
    p[19] = 0;
}

static bool read_address(const uint8_t* p, BeaconAddress* address)
{
    if (p[18] != 0 || p[19] != 0)
    {
        return false;
    }
    memcpy(address->ip, p, 16);
    address->port = read_u16(p + 16);
    return address_valid(address);
}

static void write_header(uint8_t* p, BeaconType type)
{
    memcpy(p, MAGIC, 4);
    p[4] = BEACON_VERSION;
    p[5] = static_cast<uint8_t>(type);
    p[6] = 0;
    p[7] = 0;
}

// ---------------------------------------------------------------------------
// Public helpers
// ---------------------------------------------------------------------------

uint32_t beacon_message_size(uint8_t type)
{
    switch (type)
    {
        case static_cast<uint8_t>(BeaconType::BIND):
            return BEACON_SIZE_BIND;
        case static_cast<uint8_t>(BeaconType::BOUND):
            return BEACON_SIZE_BOUND;
        case static_cast<uint8_t>(BeaconType::REGISTER):
            return BEACON_SIZE_REGISTER;
        case static_cast<uint8_t>(BeaconType::COOKIE):
            return BEACON_SIZE_COOKIE;
        case static_cast<uint8_t>(BeaconType::REGISTERED_REPLY):
            return BEACON_SIZE_REGISTERED;
        case static_cast<uint8_t>(BeaconType::MEET):
            return BEACON_SIZE_MEET;
        case static_cast<uint8_t>(BeaconType::INTRO):
            return BEACON_SIZE_INTRO;
        case static_cast<uint8_t>(BeaconType::NOT_FOUND):
            return BEACON_SIZE_NOT_FOUND;
        case static_cast<uint8_t>(BeaconType::PUNCH):
            return BEACON_SIZE_PUNCH;
        case static_cast<uint8_t>(BeaconType::PRESENCE):
            return BEACON_SIZE_PRESENCE;
        case static_cast<uint8_t>(BeaconType::PRESENT):
            return BEACON_SIZE_PRESENT;
        default:
            return 0;
    }
}

bool beacon_id_is_zero(const BeaconId* id)
{
    return all_zero(id->bytes, BEACON_ID_SIZE);
}

bool beacon_id_equal(const BeaconId* a, const BeaconId* b)
{
    return memcmp(a->bytes, b->bytes, BEACON_ID_SIZE) == 0;
}

bool beacon_address_equal(const BeaconAddress* a, const BeaconAddress* b)
{
    return a->port == b->port && memcmp(a->ip, b->ip, 16) == 0;
}

bool beacon_address_is_ipv4(const BeaconAddress* address)
{
    static constexpr uint8_t MAPPED_PREFIX[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    return memcmp(address->ip, MAPPED_PREFIX, 12) == 0;
}

// ---------------------------------------------------------------------------
// Decode: one function per type. `p` is a packet of exactly the type's size
// whose header was already checked; `out` is zeroed.
// ---------------------------------------------------------------------------

static bool decode_bind(const uint8_t* p, BeaconMessage* out)
{
    out->nonce = read_u64(p + OFFSET_NONCE);
    return all_zero(p + OFFSET_AFTER_NONCE, BEACON_SIZE_BIND - OFFSET_AFTER_NONCE);
}

static bool decode_bound(const uint8_t* p, BeaconMessage* out)
{
    out->nonce = read_u64(p + OFFSET_NONCE);
    return read_address(p + OFFSET_AFTER_NONCE, &out->address);
}

static bool decode_register(const uint8_t* p, BeaconMessage* out)
{
    out->nonce = read_u64(p + OFFSET_NONCE);
    memcpy(out->cookie, p + OFFSET_AFTER_NONCE, BEACON_COOKIE_SIZE);
    uint8_t count = p[OFFSET_REGISTER_COUNT];
    if (count < 1 || count > BEACON_MAX_IDS)
    {
        return false;
    }
    if (!all_zero(p + OFFSET_REGISTER_PAD, 3))
    {
        return false;
    }
    out->id_count = count;
    for (uint32_t i = 0; i < BEACON_MAX_IDS; i++)
    {
        const uint8_t* id = p + OFFSET_REGISTER_IDS + i * BEACON_ID_SIZE;
        bool zero = all_zero(id, BEACON_ID_SIZE);
        if (i < count)
        {
            if (zero)
            {
                return false;
            }
            memcpy(out->ids[i].bytes, id, BEACON_ID_SIZE);
        }
        else if (!zero)
        {
            return false;
        }
    }
    return true;
}

static bool decode_cookie(const uint8_t* p, BeaconMessage* out)
{
    out->nonce = read_u64(p + OFFSET_NONCE);
    memcpy(out->cookie, p + OFFSET_AFTER_NONCE, BEACON_COOKIE_SIZE);
    return true;
}

// ids [0, count) non-zero, the rest zero (REGISTER's rule).
static bool decode_ids(const uint8_t* p, uint8_t count, BeaconMessage* out)
{
    if (count < 1 || count > BEACON_MAX_IDS)
    {
        return false;
    }
    out->id_count = count;
    for (uint32_t i = 0; i < BEACON_MAX_IDS; i++)
    {
        const uint8_t* id = p + i * BEACON_ID_SIZE;
        bool zero = all_zero(id, BEACON_ID_SIZE);
        if (i < count)
        {
            if (zero)
            {
                return false;
            }
            memcpy(out->ids[i].bytes, id, BEACON_ID_SIZE);
        }
        else if (!zero)
        {
            return false;
        }
    }
    return true;
}

static bool decode_presence(const uint8_t* p, BeaconMessage* out)
{
    out->nonce = read_u64(p + OFFSET_NONCE);
    if (!all_zero(p + OFFSET_PRESENCE_PAD, 3))
    {
        return false;
    }
    return decode_ids(p + OFFSET_PRESENCE_IDS, p[OFFSET_PRESENCE_COUNT], out);
}

static bool decode_present(const uint8_t* p, BeaconMessage* out)
{
    out->nonce = read_u64(p + OFFSET_NONCE);
    if (!all_zero(p + OFFSET_PRESENT_PAD, 3))
    {
        return false;
    }
    out->present = p[OFFSET_PRESENT_BITS];
    return true;
}

static bool decode_registered(const uint8_t* p, BeaconMessage* out)
{
    out->nonce = read_u64(p + OFFSET_NONCE);
    memcpy(out->cookie, p + OFFSET_AFTER_NONCE, BEACON_COOKIE_SIZE);
    uint8_t accepted = p[OFFSET_REGISTERED_ACCEPTED];
    if (accepted > BEACON_MAX_IDS || p[OFFSET_REGISTERED_PAD] != 0)
    {
        return false;
    }
    out->id_count = accepted;
    out->ttl_seconds = read_u16(p + OFFSET_REGISTERED_TTL);
    return true;
}

// MEET, INTRO, NOT_FOUND and PUNCH all start with nonce + meeting id.
static bool decode_nonce_and_id(const uint8_t* p, BeaconMessage* out)
{
    out->nonce = read_u64(p + OFFSET_NONCE);
    memcpy(out->ids[0].bytes, p + OFFSET_AFTER_NONCE, BEACON_ID_SIZE);
    return !beacon_id_is_zero(&out->ids[0]);
}

static bool decode_meet(const uint8_t* p, BeaconMessage* out)
{
    if (!decode_nonce_and_id(p, out))
    {
        return false;
    }
    return all_zero(p + OFFSET_AFTER_16, BEACON_SIZE_MEET - OFFSET_AFTER_16);
}

static bool decode_intro(const uint8_t* p, BeaconMessage* out)
{
    if (!decode_nonce_and_id(p, out))
    {
        return false;
    }
    return read_address(p + OFFSET_AFTER_16, &out->address);
}

bool beacon_decode(const uint8_t* data, size_t size, BeaconMessage* out)
{
    *out = BeaconMessage{};
    if (data == nullptr || size < BEACON_HEADER_SIZE)
    {
        return false;
    }
    if (memcmp(data, MAGIC, 4) != 0 || data[4] != BEACON_VERSION || data[6] != 0 || data[7] != 0)
    {
        return false;
    }
    uint32_t expected = beacon_message_size(data[5]);
    if (expected == 0 || size != expected)
    {
        return false;
    }
    out->type = static_cast<BeaconType>(data[5]);

    bool ok = false;
    switch (out->type)
    {
        case BeaconType::BIND:
            ok = decode_bind(data, out);
            break;
        case BeaconType::BOUND:
            ok = decode_bound(data, out);
            break;
        case BeaconType::REGISTER:
            ok = decode_register(data, out);
            break;
        case BeaconType::COOKIE:
            ok = decode_cookie(data, out);
            break;
        case BeaconType::REGISTERED_REPLY:
            ok = decode_registered(data, out);
            break;
        case BeaconType::MEET:
            ok = decode_meet(data, out);
            break;
        case BeaconType::INTRO:
            ok = decode_intro(data, out);
            break;
        case BeaconType::NOT_FOUND:
        case BeaconType::PUNCH:
            ok = decode_nonce_and_id(data, out);
            break;
        case BeaconType::PRESENCE:
            ok = decode_presence(data, out);
            break;
        case BeaconType::PRESENT:
            ok = decode_present(data, out);
            break;
    }
    if (!ok)
    {
        *out = BeaconMessage{};
    }
    return ok;
}

// ---------------------------------------------------------------------------
// Encode: the same rules as decode, checked before anything is written.
// ---------------------------------------------------------------------------

static bool message_valid(const BeaconMessage* m)
{
    switch (m->type)
    {
        case BeaconType::BIND:
        case BeaconType::COOKIE:
            return true;
        case BeaconType::BOUND:
            return address_valid(&m->address);
        case BeaconType::PRESENT:
            return true;
        case BeaconType::REGISTER:
        case BeaconType::PRESENCE:
            if (m->id_count < 1 || m->id_count > BEACON_MAX_IDS)
            {
                return false;
            }
            for (uint32_t i = 0; i < m->id_count; i++)
            {
                if (beacon_id_is_zero(&m->ids[i]))
                {
                    return false;
                }
            }
            return true;
        case BeaconType::REGISTERED_REPLY:
            return m->id_count <= BEACON_MAX_IDS;
        case BeaconType::MEET:
        case BeaconType::NOT_FOUND:
        case BeaconType::PUNCH:
            return !beacon_id_is_zero(&m->ids[0]);
        case BeaconType::INTRO:
            return !beacon_id_is_zero(&m->ids[0]) && address_valid(&m->address);
    }
    return false;
}

uint32_t beacon_encode(const BeaconMessage* message, uint8_t* out, size_t capacity)
{
    uint32_t size = beacon_message_size(static_cast<uint8_t>(message->type));
    if (size == 0 || out == nullptr || capacity < size || !message_valid(message))
    {
        return 0;
    }
    memset(out, 0, size);
    write_header(out, message->type);
    write_u64(out + OFFSET_NONCE, message->nonce);

    switch (message->type)
    {
        case BeaconType::BIND:
            break;
        case BeaconType::BOUND:
            write_address(out + OFFSET_AFTER_NONCE, &message->address);
            break;
        case BeaconType::REGISTER:
            memcpy(out + OFFSET_AFTER_NONCE, message->cookie, BEACON_COOKIE_SIZE);
            out[OFFSET_REGISTER_COUNT] = message->id_count;
            // Only ids [0, count) are written: the rest stay zero, as decode requires.
            for (uint32_t i = 0; i < message->id_count; i++)
            {
                memcpy(out + OFFSET_REGISTER_IDS + i * BEACON_ID_SIZE, message->ids[i].bytes, BEACON_ID_SIZE);
            }
            break;
        case BeaconType::COOKIE:
            memcpy(out + OFFSET_AFTER_NONCE, message->cookie, BEACON_COOKIE_SIZE);
            break;
        case BeaconType::REGISTERED_REPLY:
            memcpy(out + OFFSET_AFTER_NONCE, message->cookie, BEACON_COOKIE_SIZE);
            out[OFFSET_REGISTERED_ACCEPTED] = message->id_count;
            write_u16(out + OFFSET_REGISTERED_TTL, message->ttl_seconds);
            break;
        case BeaconType::MEET:
        case BeaconType::NOT_FOUND:
        case BeaconType::PUNCH:
            memcpy(out + OFFSET_AFTER_NONCE, message->ids[0].bytes, BEACON_ID_SIZE);
            break;
        case BeaconType::INTRO:
            memcpy(out + OFFSET_AFTER_NONCE, message->ids[0].bytes, BEACON_ID_SIZE);
            write_address(out + OFFSET_AFTER_16, &message->address);
            break;
        case BeaconType::PRESENCE:
            out[OFFSET_PRESENCE_COUNT] = message->id_count;
            for (uint32_t i = 0; i < message->id_count; i++)
            {
                memcpy(out + OFFSET_PRESENCE_IDS + i * BEACON_ID_SIZE, message->ids[i].bytes, BEACON_ID_SIZE);
            }
            break;
        case BeaconType::PRESENT:
            out[OFFSET_PRESENT_BITS] = message->present;
            break;
    }
    return size;
}

// ---------------------------------------------------------------------------
// Texts
// ---------------------------------------------------------------------------

size_t beacon_utf8_next(const uint8_t* text, size_t size, uint32_t* code)
{
    *code = 0;
    if (size == 0)
    {
        return 0;
    }
    uint8_t c = text[0];
    uint32_t value = 0;
    size_t length = 0;
    if (c < 0x80)
    {
        *code = c;
        return 1;
    }
    if (c >= 0xc2 && c <= 0xdf)
    {
        value = c & 0x1fu;
        length = 2;
    }
    else if (c >= 0xe0 && c <= 0xef)
    {
        value = c & 0x0fu;
        length = 3;
    }
    else if (c >= 0xf0 && c <= 0xf4)
    {
        value = c & 0x07u;
        length = 4;
    }
    else
    {
        return 0;
    }
    if (length > size)
    {
        return 0;
    }
    for (size_t i = 1; i < length; i++)
    {
        if ((text[i] & 0xc0u) != 0x80u)
        {
            return 0;
        }
        value = value << 6 | (text[i] & 0x3fu);
    }
    if ((length == 3 && value < 0x800) || (length == 4 && (value < 0x10000 || value > 0x10ffff)) ||
        (value >= 0xd800 && value <= 0xdfff))
    {
        return 0;
    }
    *code = value;
    return length;
}

bool beacon_text_valid(const uint8_t* text, size_t size)
{
    size_t at = 0;
    while (at < size)
    {
        uint32_t code = 0;
        size_t length = beacon_utf8_next(text + at, size - at, &code);
        if (length == 0 || code < 0x20 || (code >= 0x7f && code <= 0x9f))
        {
            return false;
        }
        at += length;
    }
    return true;
}

enum class TextKind : uint8_t
{
    UTF8,
    ASCII,      // printable
    HEX,        // lowercase digits
    CORE_ID,    // a-z, 0-9, '_', '-'
};

static bool text_char_fits(uint8_t c, TextKind kind)
{
    bool digit = c >= '0' && c <= '9';
    switch (kind)
    {
        case TextKind::ASCII:
            return c >= 0x20 && c < 0x7f;
        case TextKind::HEX:
            return digit || (c >= 'a' && c <= 'f');
        case TextKind::CORE_ID:
            return digit || (c >= 'a' && c <= 'z') || c == '_' || c == '-';
        default:
            return true;    // UTF-8 is checked whole (beacon_text_valid)
    }
}

static bool text_fits(const uint8_t* text, size_t size, TextKind kind)
{
    if (kind == TextKind::UTF8)
    {
        return beacon_text_valid(text, size);
    }
    for (size_t i = 0; i < size; i++)
    {
        if (!text_char_fits(text[i], kind))
        {
            return false;
        }
    }
    return true;
}

// A text field of `size` bytes, zero after the text, into `out` (size + 1 bytes).
static bool read_text(const uint8_t* field, size_t size, TextKind kind, bool required, char* out)
{
    size_t length = 0;
    while (length < size && field[length] != 0)
    {
        length++;
    }
    if ((required && length == 0) || !text_fits(field, length, kind) || !all_zero(field + length, static_cast<uint32_t>(size - length)))
    {
        return false;
    }
    memcpy(out, field, length);
    out[length] = '\0';
    return true;
}

static bool write_text(const char* text, size_t size, TextKind kind, bool required, uint8_t* field)
{
    size_t length = strlen(text);
    if (length > size || (required && length == 0) ||
        !text_fits(reinterpret_cast<const uint8_t*>(text), length, kind))
    {
        return false;
    }
    memset(field, 0, size);
    memcpy(field, text, length);
    return true;
}

struct CodeRange
{
    uint32_t first = 0;
    uint32_t last = 0;
};

static bool in_ranges(uint32_t code, const CodeRange* ranges, size_t count)
{
    for (size_t i = 0; i < count; i++)
    {
        if (code >= ranges[i].first && code <= ranges[i].last)
        {
            return true;
        }
    }
    return false;
}

// Characters nobody sees, or that change how the rest is drawn: soft hyphen,
// fillers, zero width, bidirectional controls, blanks other than the space
// and the ideographic one, variation selectors, private use, tags.
static bool code_hidden(uint32_t code)
{
    static constexpr CodeRange HIDDEN[] = {
        {0x00a0, 0x00a0},   {0x00ad, 0x00ad},   {0x034f, 0x034f},   {0x061c, 0x061c},   {0x115f, 0x1160},
        {0x1680, 0x1680},   {0x17b4, 0x17b5},   {0x180b, 0x180f},   {0x2000, 0x200f},   {0x2028, 0x202f},
        {0x205f, 0x206f},   {0x2800, 0x2800},   {0x3164, 0x3164},   {0xe000, 0xf8ff},   {0xfdd0, 0xfdef},
        {0xfe00, 0xfe0f},   {0xfeff, 0xfeff},   {0xffa0, 0xffa0},   {0xfff0, 0xffff},   {0x1bca0, 0x1bca3},
        {0x1d173, 0x1d17a}, {0xe0000, 0x10ffff}};
    return in_ranges(code, HIDDEN, sizeof(HIDDEN) / sizeof(HIDDEN[0]));
}

static bool code_combines(uint32_t code)
{
    static constexpr CodeRange MARKS[] = {{0x0300, 0x036f}, {0x0483, 0x0489}, {0x1ab0, 0x1aff},
                                          {0x1dc0, 0x1dff}, {0x20d0, 0x20ff}, {0xfe20, 0xfe2f}};
    return in_ranges(code, MARKS, sizeof(MARKS) / sizeof(MARKS[0]));
}

static char ascii_lower(char c)
{
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}

static bool starts_with_nocase(const char* text, const char* prefix)
{
    for (size_t i = 0; prefix[i] != '\0'; i++)
    {
        if (ascii_lower(text[i]) != prefix[i])
        {
            return false;   // (a shorter text stops here at its end)
        }
    }
    return true;
}

// "://", "www.", or a word with a dot inside it and a slash after that. A dot
// alone is fine: "Mr.Driller", "Super Mario Bros.".
static bool text_has_address(const char* text)
{
    bool dotted = false;
    for (size_t i = 0; text[i] != '\0'; i++)
    {
        if (starts_with_nocase(text + i, "://") || starts_with_nocase(text + i, "www."))
        {
            return true;
        }
        char next = text[i + 1];
        if (text[i] == ' ')
        {
            dotted = false;
        }
        else if (text[i] == '.' && i > 0 && text[i - 1] != ' ' && next != '\0' && next != ' ' && next != '/')
        {
            dotted = true;
        }
        else if (text[i] == '/' && dotted)
        {
            return true;
        }
    }
    return false;
}

bool beacon_room_text_allowed(const char* text)
{
    static constexpr uint32_t MAX_MARKS = 2;    // in a row: enough for any language, too few to pile up
    static constexpr uint32_t IDEOGRAPHIC_SPACE = 0x3000;
    const uint8_t* bytes = reinterpret_cast<const uint8_t*>(text);
    size_t size = strlen(text);
    size_t at = 0;
    uint32_t marks = 0;
    uint32_t last = 0;
    while (at < size)
    {
        uint32_t code = 0;
        size_t length = beacon_utf8_next(bytes + at, size - at, &code);
        if (length == 0 || code_hidden(code))
        {
            return false;
        }
        marks = code_combines(code) ? marks + 1 : 0;
        bool blank = code == ' ' || code == IDEOGRAPHIC_SPACE;
        if (marks > MAX_MARKS || (at == 0 && (blank || marks > 0)))
        {
            return false;
        }
        last = code;
        at += length;
    }
    return last != ' ' && last != IDEOGRAPHIC_SPACE && !text_has_address(text);
}

bool beacon_room_info_allowed(const BeaconRoomInfo* info)
{
    return beacon_room_text_allowed(info->title) && beacon_room_text_allowed(info->system) &&
           beacon_room_text_allowed(info->core_name) && beacon_room_text_allowed(info->core_version);
}

// ---------------------------------------------------------------------------
// Public rooms: the room info and the list
// ---------------------------------------------------------------------------

static constexpr uint32_t INFO_MODE = 0;
static constexpr uint32_t INFO_SEATS = 1;           // 4 bytes
static constexpr uint32_t INFO_PAD = 5;             // 3 zero bytes
static constexpr uint32_t INFO_TITLE = 8;
static constexpr uint32_t INFO_SYSTEM = 72;
static constexpr uint32_t INFO_CORE_NAME = 104;
static constexpr uint32_t INFO_CORE_VERSION = 168;
static constexpr uint32_t INFO_CORE_BUILD = 232;
static constexpr uint32_t INFO_CORE_ID = 296;
static constexpr uint32_t INFO_GAME_ID = 328;
static constexpr uint32_t INFO_GROUP = 376;
static constexpr uint32_t INFO_PROTOCOL = 408;
static constexpr uint32_t INFO_HOST_CHECK = 440;
static constexpr uint32_t INFO_EXTRA = 472;
static_assert(INFO_EXTRA + 32 == BEACON_ROOM_INFO_SIZE, "room info layout");

static bool seats_fit(const uint8_t* seats)
{
    return seats[1] <= BEACON_SEATS_MAX && seats[3] <= BEACON_SEATS_MAX && seats[0] <= seats[1] &&
           seats[2] <= seats[3] && seats[1] + seats[3] > 0;
}

// ROLLBACK runs the same game on every device, and LINK_CABLE runs the host's
// game on the guest's device too, so the list has to say which.
static bool has_game_id(const BeaconRoomInfo* info)
{
    bool needed = info->mode == BeaconRoomMode::ROLLBACK || info->mode == BeaconRoomMode::LINK_CABLE;
    return !needed || info->game_id[0] != '\0';
}

bool beacon_room_info_decode(const uint8_t* data, BeaconRoomInfo* out)
{
    *out = BeaconRoomInfo{};
    if (data[INFO_MODE] > static_cast<uint8_t>(BeaconRoomMode::LINK_CABLE) || !seats_fit(data + INFO_SEATS) ||
        !all_zero(data + INFO_PAD, 3))
    {
        return false;
    }
    out->mode = static_cast<BeaconRoomMode>(data[INFO_MODE]);
    out->players_in = data[INFO_SEATS];
    out->player_seats = data[INFO_SEATS + 1];
    out->spectators_in = data[INFO_SEATS + 2];
    out->spectator_seats = data[INFO_SEATS + 3];
    memcpy(out->host_check, data + INFO_HOST_CHECK, sizeof(out->host_check));
    memcpy(out->extra, data + INFO_EXTRA, sizeof(out->extra));
    return read_text(data + INFO_TITLE, sizeof(out->title) - 1, TextKind::UTF8, true, out->title) &&
           read_text(data + INFO_SYSTEM, sizeof(out->system) - 1, TextKind::UTF8, false, out->system) &&
           read_text(data + INFO_CORE_NAME, sizeof(out->core_name) - 1, TextKind::UTF8, true, out->core_name) &&
           read_text(data + INFO_CORE_VERSION, sizeof(out->core_version) - 1, TextKind::UTF8, false,
                     out->core_version) &&
           read_text(data + INFO_CORE_BUILD, sizeof(out->core_build) - 1, TextKind::HEX, false, out->core_build) &&
           read_text(data + INFO_CORE_ID, sizeof(out->core_id) - 1, TextKind::CORE_ID, false, out->core_id) &&
           read_text(data + INFO_GAME_ID, sizeof(out->game_id) - 1, TextKind::ASCII, false, out->game_id) &&
           read_text(data + INFO_GROUP, sizeof(out->group) - 1, TextKind::ASCII, false, out->group) &&
           read_text(data + INFO_PROTOCOL, sizeof(out->protocol) - 1, TextKind::ASCII, false, out->protocol) &&
           has_game_id(out);
}

bool beacon_room_info_encode(const BeaconRoomInfo* info, uint8_t* out)
{
    memset(out, 0, BEACON_ROOM_INFO_SIZE);
    out[INFO_MODE] = static_cast<uint8_t>(info->mode);
    out[INFO_SEATS] = info->players_in;
    out[INFO_SEATS + 1] = info->player_seats;
    out[INFO_SEATS + 2] = info->spectators_in;
    out[INFO_SEATS + 3] = info->spectator_seats;
    memcpy(out + INFO_HOST_CHECK, info->host_check, sizeof(info->host_check));
    memcpy(out + INFO_EXTRA, info->extra, sizeof(info->extra));
    return info->mode <= BeaconRoomMode::LINK_CABLE && seats_fit(out + INFO_SEATS) &&
           write_text(info->title, sizeof(info->title) - 1, TextKind::UTF8, true, out + INFO_TITLE) &&
           write_text(info->system, sizeof(info->system) - 1, TextKind::UTF8, false, out + INFO_SYSTEM) &&
           write_text(info->core_name, sizeof(info->core_name) - 1, TextKind::UTF8, true, out + INFO_CORE_NAME) &&
           write_text(info->core_version, sizeof(info->core_version) - 1, TextKind::UTF8, false,
                      out + INFO_CORE_VERSION) &&
           write_text(info->core_build, sizeof(info->core_build) - 1, TextKind::HEX, false, out + INFO_CORE_BUILD) &&
           write_text(info->core_id, sizeof(info->core_id) - 1, TextKind::CORE_ID, false, out + INFO_CORE_ID) &&
           write_text(info->game_id, sizeof(info->game_id) - 1, TextKind::ASCII, false, out + INFO_GAME_ID) &&
           write_text(info->group, sizeof(info->group) - 1, TextKind::ASCII, false, out + INFO_GROUP) &&
           write_text(info->protocol, sizeof(info->protocol) - 1, TextKind::ASCII, false, out + INFO_PROTOCOL) &&
           has_game_id(info);
}

static constexpr uint8_t LIST_MAGIC[4] = {'M', 'T', 'B', 'R'};
static constexpr uint8_t LIST_VERSION = 1;
static constexpr uint32_t RECORD_TOKEN = BEACON_LINK_ROOM_SIZE;
static constexpr uint32_t RECORD_PAD = 39;
static constexpr uint32_t RECORD_MEETING = 40;
static constexpr uint32_t RECORD_NAME = 56;
static constexpr uint32_t RECORD_SECONDS = 88;
static constexpr uint32_t RECORD_PAD_2 = 92;
static constexpr uint32_t RECORD_INFO = 96;
static_assert(RECORD_TOKEN + BEACON_LINK_TOKEN_SIZE == RECORD_PAD, "record layout");
static_assert(RECORD_NAME + BEACON_ROOM_MAX_NAME == RECORD_SECONDS, "record layout");

static bool base32_fits(const uint8_t* text, size_t size)
{
    for (size_t i = 0; i < size; i++)
    {
        if (!((text[i] >= 'a' && text[i] <= 'z') || (text[i] >= '2' && text[i] <= '7')))
        {
            return false;
        }
    }
    return true;
}

bool beacon_room_list_open(const uint8_t* data, size_t size, BeaconRoomList* out)
{
    *out = BeaconRoomList{};
    if (size < BEACON_ROOM_LIST_HEAD_SIZE || memcmp(data, LIST_MAGIC, 4) != 0 || data[4] != LIST_VERSION ||
        data[5] != 0 || !all_zero(data + 10, 6))
    {
        return false;
    }
    uint32_t record_size = read_u16(data + 6);
    uint32_t count = read_u16(data + 8);
    if (record_size < BEACON_ROOM_RECORD_SIZE || record_size > BEACON_ROOM_RECORD_MAX_SIZE || record_size % 4 != 0 ||
        count > BEACON_ROOM_LIST_MAX_COUNT ||
        size != BEACON_ROOM_LIST_HEAD_SIZE + static_cast<size_t>(count) * record_size)
    {
        return false;
    }
    out->records = data + BEACON_ROOM_LIST_HEAD_SIZE;
    out->record_size = record_size;
    out->count = count;
    return true;
}

bool beacon_room_list_get(const BeaconRoomList* list, uint32_t index, BeaconRoomRecord* out)
{
    *out = BeaconRoomRecord{};
    if (index >= list->count)
    {
        return false;
    }
    const uint8_t* record = list->records + static_cast<size_t>(index) * list->record_size;
    if (!base32_fits(record, RECORD_PAD) || record[RECORD_PAD] != 0 || !all_zero(record + RECORD_PAD_2, 4))
    {
        return false;
    }
    memcpy(out->room, record, BEACON_LINK_ROOM_SIZE);
    memcpy(out->token, record + RECORD_TOKEN, BEACON_LINK_TOKEN_SIZE);
    memcpy(out->meeting.bytes, record + RECORD_MEETING, BEACON_ID_SIZE);
    out->open_seconds = static_cast<uint32_t>(read_u16(record + RECORD_SECONDS)) |
                        static_cast<uint32_t>(read_u16(record + RECORD_SECONDS + 2)) << 16;
    return !beacon_id_is_zero(&out->meeting) &&
           read_text(record + RECORD_NAME, BEACON_ROOM_MAX_NAME, TextKind::UTF8, true, out->name) &&
           beacon_room_info_decode(record + RECORD_INFO, &out->info);
}

bool beacon_room_list_encode_head(uint32_t count, uint8_t* out)
{
    if (count > BEACON_ROOM_LIST_MAX_COUNT)
    {
        return false;
    }
    memset(out, 0, BEACON_ROOM_LIST_HEAD_SIZE);
    memcpy(out, LIST_MAGIC, 4);
    out[4] = LIST_VERSION;
    write_u16(out + 6, static_cast<uint16_t>(BEACON_ROOM_RECORD_SIZE));
    write_u16(out + 8, static_cast<uint16_t>(count));
    return true;
}

bool beacon_room_list_encode_record(const BeaconRoomRecord* record, uint8_t* out)
{
    memset(out, 0, BEACON_ROOM_RECORD_SIZE);
    if (strlen(record->room) != BEACON_LINK_ROOM_SIZE || strlen(record->token) != BEACON_LINK_TOKEN_SIZE ||
        beacon_id_is_zero(&record->meeting))
    {
        return false;
    }
    memcpy(out, record->room, BEACON_LINK_ROOM_SIZE);
    memcpy(out + RECORD_TOKEN, record->token, BEACON_LINK_TOKEN_SIZE);
    memcpy(out + RECORD_MEETING, record->meeting.bytes, BEACON_ID_SIZE);
    write_u16(out + RECORD_SECONDS, static_cast<uint16_t>(record->open_seconds & 0xffffu));
    write_u16(out + RECORD_SECONDS + 2, static_cast<uint16_t>(record->open_seconds >> 16));
    return base32_fits(out, RECORD_PAD) &&
           write_text(record->name, BEACON_ROOM_MAX_NAME, TextKind::UTF8, true, out + RECORD_NAME) &&
           beacon_room_info_encode(&record->info, out + RECORD_INFO);
}

// ---------------------------------------------------------------------------
// Signaling
// ---------------------------------------------------------------------------

static constexpr uint32_t OFFSET_ROOM = 8;
static constexpr uint32_t OFFSET_ROOM_END = 24;    // JOIN's role, JOINED's flag, REFUSED's reason, SIGNAL's blob
static constexpr uint32_t OFFSET_ROOM_PAD = 25;    // 3 zero bytes after that byte
static_assert(OFFSET_ROOM + BEACON_ID_SIZE == OFFSET_ROOM_END, "room layout");
static_assert(OFFSET_ROOM_END == BEACON_SIGNALING_SIZE_ROOM, "room-only layout");
static_assert(OFFSET_ROOM_PAD + 3 == BEACON_SIGNALING_SIZE_JOIN, "JOIN layout");
static_assert(OFFSET_ROOM_END == BEACON_SIGNALING_SIGNAL_HEADER, "SIGNAL layout");
static constexpr uint32_t OFFSET_PUBLISH_KEY = 24;
static constexpr uint32_t OFFSET_PUBLISH_INFO = OFFSET_PUBLISH_KEY + BEACON_OWNER_KEY_SIZE;
static_assert(OFFSET_PUBLISH_INFO + BEACON_ROOM_INFO_SIZE == BEACON_SIGNALING_SIZE_PUBLISH, "PUBLISH layout");

static uint32_t signaling_fixed_size(uint8_t type)
{
    switch (type)
    {
        case static_cast<uint8_t>(BeaconSignalingType::JOIN):
            return BEACON_SIGNALING_SIZE_JOIN;
        case static_cast<uint8_t>(BeaconSignalingType::JOINED):
            return BEACON_SIGNALING_SIZE_JOINED;
        case static_cast<uint8_t>(BeaconSignalingType::REFUSED):
            return BEACON_SIGNALING_SIZE_REFUSED;
        case static_cast<uint8_t>(BeaconSignalingType::LEAVE):
        case static_cast<uint8_t>(BeaconSignalingType::PEER_JOINED):
        case static_cast<uint8_t>(BeaconSignalingType::LEFT):
        case static_cast<uint8_t>(BeaconSignalingType::NOT_FOUND):
            return BEACON_SIGNALING_SIZE_ROOM;
        case static_cast<uint8_t>(BeaconSignalingType::GUEST_JOINED):
        case static_cast<uint8_t>(BeaconSignalingType::GUEST_LEFT):
            return BEACON_SIGNALING_SIZE_GUEST;
        case static_cast<uint8_t>(BeaconSignalingType::PUBLISH):
            return BEACON_SIGNALING_SIZE_PUBLISH;
        case static_cast<uint8_t>(BeaconSignalingType::PUBLISHED):
            return BEACON_SIGNALING_SIZE_PUBLISHED;
        default:
            return 0;   // SIGNAL, GUEST_SIGNAL, PING_SIGNAL (variable) or not a signaling type
    }
}

static bool valid_role(uint8_t role)
{
    return role >= static_cast<uint8_t>(BeaconRole::HOST) && role <= static_cast<uint8_t>(BeaconRole::PING);
}

static bool valid_refusal(uint8_t reason)
{
    return reason >= static_cast<uint8_t>(BeaconRefusal::ROOMS_PER_CONNECTION) &&
           reason <= static_cast<uint8_t>(BeaconRefusal::PUBLIC_TEXT);
}

bool beacon_signaling_decode(const uint8_t* data, size_t size, BeaconSignalingMessage* out)
{
    *out = BeaconSignalingMessage{};
    if (size < BEACON_SIGNALING_SIZE_ROOM || memcmp(data, MAGIC, 4) != 0 || data[4] != BEACON_VERSION ||
        data[6] != 0 || data[7] != 0)
    {
        return false;
    }
    uint8_t type = data[5];
    if (type == static_cast<uint8_t>(BeaconSignalingType::SIGNAL))
    {
        if (size <= BEACON_SIGNALING_SIGNAL_HEADER || size > BEACON_SIGNALING_MAX_SIZE)
        {
            return false;
        }
        out->blob = data + BEACON_SIGNALING_SIGNAL_HEADER;
        out->blob_size = static_cast<uint32_t>(size - BEACON_SIGNALING_SIGNAL_HEADER);
    }
    else if (type == static_cast<uint8_t>(BeaconSignalingType::GUEST_SIGNAL) ||
             type == static_cast<uint8_t>(BeaconSignalingType::PING_SIGNAL))
    {
        if (size <= BEACON_SIGNALING_GUEST_SIGNAL_HEADER || size > BEACON_SIGNALING_MAX_SIZE)
        {
            return false;
        }
        out->blob = data + BEACON_SIGNALING_GUEST_SIGNAL_HEADER;
        out->blob_size = static_cast<uint32_t>(size - BEACON_SIGNALING_GUEST_SIGNAL_HEADER);
    }
    else
    {
        uint32_t expected = signaling_fixed_size(type);
        if (expected == 0 || size != expected)
        {
            return false;
        }
    }
    memcpy(out->room.bytes, data + OFFSET_ROOM, BEACON_ID_SIZE);
    if (beacon_id_is_zero(&out->room))
    {
        return false;
    }
    out->type = static_cast<BeaconSignalingType>(type);
    switch (out->type)
    {
        case BeaconSignalingType::JOIN:
            if (!valid_role(data[OFFSET_ROOM_END]))
            {
                return false;
            }
            out->role = static_cast<BeaconRole>(data[OFFSET_ROOM_END]);
            return all_zero(data + OFFSET_ROOM_PAD, 3);
        case BeaconSignalingType::JOINED:
            if (data[OFFSET_ROOM_END] > 1)
            {
                return false;
            }
            out->peer_present = data[OFFSET_ROOM_END];
            return all_zero(data + OFFSET_ROOM_PAD, 3);
        case BeaconSignalingType::REFUSED:
            if (!valid_refusal(data[OFFSET_ROOM_END]))
            {
                return false;
            }
            out->reason = static_cast<BeaconRefusal>(data[OFFSET_ROOM_END]);
            return all_zero(data + OFFSET_ROOM_PAD, 3);
        case BeaconSignalingType::GUEST_JOINED:
        case BeaconSignalingType::GUEST_LEFT:
        case BeaconSignalingType::GUEST_SIGNAL:
            if (data[OFFSET_ROOM_END] >= BEACON_SIGNALING_MAX_GUESTS)
            {
                return false;
            }
            out->guest = data[OFFSET_ROOM_END];
            return all_zero(data + OFFSET_ROOM_PAD, 3);
        case BeaconSignalingType::PING_SIGNAL:
            if (data[OFFSET_ROOM_END] >= BEACON_SIGNALING_MAX_PINGS)
            {
                return false;
            }
            out->ping = data[OFFSET_ROOM_END];
            return all_zero(data + OFFSET_ROOM_PAD, 3);
        case BeaconSignalingType::PUBLISH:
        {
            BeaconRoomInfo info;
            out->owner_key = data + OFFSET_PUBLISH_KEY;
            out->room_info = data + OFFSET_PUBLISH_INFO;
            return beacon_room_info_decode(out->room_info, &info);
        }
        case BeaconSignalingType::PUBLISHED:
            return read_text(data + OFFSET_ROOM_END, BEACON_ROOM_MAX_NAME, TextKind::UTF8, true, out->name);
        default:
            return true;
    }
}

uint32_t beacon_signaling_encode(const BeaconSignalingMessage* message, uint8_t* out, size_t capacity)
{
    uint8_t type = static_cast<uint8_t>(message->type);
    uint32_t size = 0;
    if (message->type == BeaconSignalingType::SIGNAL)
    {
        if (message->blob == nullptr || message->blob_size < 1 || message->blob_size > BEACON_SIGNALING_MAX_BLOB)
        {
            return 0;
        }
        size = BEACON_SIGNALING_SIGNAL_HEADER + message->blob_size;
    }
    else if (message->type == BeaconSignalingType::GUEST_SIGNAL || message->type == BeaconSignalingType::PING_SIGNAL)
    {
        if (message->blob == nullptr || message->blob_size < 1 || message->blob_size > BEACON_SIGNALING_MAX_GUEST_BLOB)
        {
            return 0;
        }
        size = BEACON_SIGNALING_GUEST_SIGNAL_HEADER + message->blob_size;
    }
    else
    {
        size = signaling_fixed_size(type);
    }
    if (size == 0 || capacity < size || beacon_id_is_zero(&message->room))
    {
        return 0;
    }
    switch (message->type)
    {
        case BeaconSignalingType::JOIN:
            if (!valid_role(static_cast<uint8_t>(message->role)))
            {
                return 0;
            }
            break;
        case BeaconSignalingType::JOINED:
            if (message->peer_present > 1)
            {
                return 0;
            }
            break;
        case BeaconSignalingType::REFUSED:
            if (!valid_refusal(static_cast<uint8_t>(message->reason)))
            {
                return 0;
            }
            break;
        case BeaconSignalingType::GUEST_JOINED:
        case BeaconSignalingType::GUEST_LEFT:
        case BeaconSignalingType::GUEST_SIGNAL:
            if (message->guest >= BEACON_SIGNALING_MAX_GUESTS)
            {
                return 0;
            }
            break;
        case BeaconSignalingType::PING_SIGNAL:
            if (message->ping >= BEACON_SIGNALING_MAX_PINGS)
            {
                return 0;
            }
            break;
        case BeaconSignalingType::PUBLISH:
        {
            BeaconRoomInfo info;
            if (message->owner_key == nullptr || message->room_info == nullptr ||
                !beacon_room_info_decode(message->room_info, &info))
            {
                return 0;
            }
            break;
        }
        case BeaconSignalingType::PUBLISHED:
        {
            uint8_t name[BEACON_ROOM_MAX_NAME];
            if (!write_text(message->name, sizeof(name), TextKind::UTF8, true, name))
            {
                return 0;
            }
            break;
        }
        default:
            break;
    }
    memset(out, 0, size);
    memcpy(out, MAGIC, 4);
    out[4] = BEACON_VERSION;
    out[5] = type;
    memcpy(out + OFFSET_ROOM, message->room.bytes, BEACON_ID_SIZE);
    switch (message->type)
    {
        case BeaconSignalingType::JOIN:
            out[OFFSET_ROOM_END] = static_cast<uint8_t>(message->role);
            break;
        case BeaconSignalingType::JOINED:
            out[OFFSET_ROOM_END] = message->peer_present;
            break;
        case BeaconSignalingType::REFUSED:
            out[OFFSET_ROOM_END] = static_cast<uint8_t>(message->reason);
            break;
        case BeaconSignalingType::SIGNAL:
            memcpy(out + BEACON_SIGNALING_SIGNAL_HEADER, message->blob, message->blob_size);
            break;
        case BeaconSignalingType::GUEST_JOINED:
        case BeaconSignalingType::GUEST_LEFT:
            out[OFFSET_ROOM_END] = message->guest;
            break;
        case BeaconSignalingType::GUEST_SIGNAL:
            out[OFFSET_ROOM_END] = message->guest;
            memcpy(out + BEACON_SIGNALING_GUEST_SIGNAL_HEADER, message->blob, message->blob_size);
            break;
        case BeaconSignalingType::PING_SIGNAL:
            out[OFFSET_ROOM_END] = message->ping;
            memcpy(out + BEACON_SIGNALING_GUEST_SIGNAL_HEADER, message->blob, message->blob_size);
            break;
        case BeaconSignalingType::PUBLISH:
            memcpy(out + OFFSET_PUBLISH_KEY, message->owner_key, BEACON_OWNER_KEY_SIZE);
            memcpy(out + OFFSET_PUBLISH_INFO, message->room_info, BEACON_ROOM_INFO_SIZE);
            break;
        case BeaconSignalingType::PUBLISHED:
            write_text(message->name, BEACON_ROOM_MAX_NAME, TextKind::UTF8, true, out + OFFSET_ROOM_END);
            break;
        default:
            break;
    }
    return size;
}
