// Runs fuzz_rooms without libFuzzer: a list of two rooms with every byte
// changed, cut and grown, and random texts made of pieces that matter.

#include "beacon_wire.h"

#include <cstdio>
#include <cstring>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

static uint64_t g_runs = 0;

static void run(const uint8_t* data, size_t size)
{
    LLVMFuzzerTestOneInput(data, size);
    g_runs++;
}

// xorshift64: deterministic, so a failure repeats.
static uint64_t next_random(uint64_t* state)
{
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static bool sample(uint8_t* out)
{
    BeaconRoomRecord record;
    snprintf(record.room, sizeof(record.room), "7hqelxhbgx2e3");
    snprintf(record.token, sizeof(record.token), "abcdefghijklmnopqrstuvwxyz");
    memset(record.meeting.bytes, 0x33, BEACON_ID_SIZE);
    snprintf(record.name, sizeof(record.name), "Lively Lynx");
    record.open_seconds = 77;
    record.info.player_seats = 2;
    snprintf(record.info.title, sizeof(record.info.title), "Pok\xc3\xa9mon Diamond");
    snprintf(record.info.system, sizeof(record.info.system), "Nintendo DS");
    snprintf(record.info.core_name, sizeof(record.info.core_name), "melonDS DS");
    snprintf(record.info.core_id, sizeof(record.info.core_id), "melondsds");
    return beacon_room_list_encode_head(2, out) &&
           beacon_room_list_encode_record(&record, out + BEACON_ROOM_LIST_HEAD_SIZE) &&
           beacon_room_list_encode_record(&record, out + BEACON_ROOM_LIST_HEAD_SIZE + BEACON_ROOM_RECORD_SIZE);
}

int main()
{
    static constexpr size_t SIZE = BEACON_ROOM_LIST_HEAD_SIZE + 2 * BEACON_ROOM_RECORD_SIZE;
    static uint8_t list[SIZE + 64];
    static uint8_t mutated[SIZE + 64];
    if (!sample(list))
    {
        fprintf(stderr, "FAIL: the sample list doesn't encode\n");
        return 1;
    }
    static constexpr uint8_t BYTE_VALUES[] = {0x00, 0x01, 0x03, 0x11, 0x1f, ' ', '.', '/', '2', 'a', 'A',
                                              0x7f, 0x80, 0xc2, 0xe2, 0xf4, 0xff};
    for (size_t at = 0; at < SIZE; at++)
    {
        for (size_t v = 0; v < sizeof(BYTE_VALUES); v++)
        {
            memcpy(mutated, list, SIZE);
            mutated[at] = BYTE_VALUES[v];
            run(mutated, SIZE);
            // The same bytes from the first record's room info on.
            run(mutated + BEACON_ROOM_LIST_HEAD_SIZE + 96, SIZE - BEACON_ROOM_LIST_HEAD_SIZE - 96);
        }
    }
    for (size_t cut = 0; cut <= SIZE + 64; cut++)
    {
        run(list, cut);
    }
    static const char* PIECES[] = {"www", ".", "/", ":", "//", " ", "example", "com", "\xe3\x80\x80", "\xe2\x80\x8b",
                                   "\xe2\x80\xae", "\xcc\x81", "e", "\xc2", "\xa0", "\xf0\x9f\x8e\xae", "\xff", "@"};
    uint64_t state = 0x2545f4914f6cdd1dull;
    for (uint32_t i = 0; i < 500000; i++)
    {
        std::string text;
        uint32_t count = static_cast<uint32_t>(next_random(&state) % 12);
        for (uint32_t p = 0; p < count; p++)
        {
            text += PIECES[next_random(&state) % (sizeof(PIECES) / sizeof(PIECES[0]))];
        }
        run(reinterpret_cast<const uint8_t*>(text.data()), text.size());
    }
    printf("fuzz_rooms_replay: %llu inputs, no failures\n", static_cast<unsigned long long>(g_runs));
    return 0;
}
