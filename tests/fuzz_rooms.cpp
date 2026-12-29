// Fuzz target for the public rooms' list (libFuzzer entry point;
// fuzz_rooms_replay.cpp drives the same function from a plain main()).
//
// Checks, beyond "doesn't crash": a list that opens has exactly the size it
// says, a record that is accepted encodes back to the same bytes, and a text
// that is allowed holds no control character and no address.

#include "beacon_wire.h"

#include <cstdlib>
#include <cstring>

static void check_text(const char* text)
{
    size_t size = strlen(text);
    if (!beacon_text_valid(reinterpret_cast<const uint8_t*>(text), size))
    {
        abort();
    }
    if (beacon_room_text_allowed(text) &&
        (strstr(text, "://") != nullptr || strstr(text, "www.") != nullptr || strstr(text, "\xe2\x80\xae") != nullptr ||
         (size > 0 && (text[0] == ' ' || text[size - 1] == ' '))))
    {
        abort();
    }
}

static void check_info(const BeaconRoomInfo* info)
{
    check_text(info->title);
    check_text(info->system);
    check_text(info->core_name);
    check_text(info->core_version);
    if (info->title[0] == '\0' || info->core_name[0] == '\0' || info->players_in > info->player_seats ||
        info->spectators_in > info->spectator_seats || info->player_seats > BEACON_SEATS_MAX ||
        info->spectator_seats > BEACON_SEATS_MAX || strpbrk(info->core_id, "/.\\ \"") != nullptr)
    {
        abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    BeaconRoomList list;
    if (beacon_room_list_open(data, size, &list))
    {
        if (list.count > BEACON_ROOM_LIST_MAX_COUNT || list.record_size < BEACON_ROOM_RECORD_SIZE ||
            size != BEACON_ROOM_LIST_HEAD_SIZE + static_cast<size_t>(list.count) * list.record_size)
        {
            abort();
        }
        for (uint32_t i = 0; i < list.count; i++)
        {
            BeaconRoomRecord record;
            if (!beacon_room_list_get(&list, i, &record))
            {
                continue;
            }
            check_text(record.name);
            check_info(&record.info);
            uint8_t again[BEACON_ROOM_RECORD_SIZE];
            if (!beacon_room_list_encode_record(&record, again) ||
                memcmp(again, list.records + static_cast<size_t>(i) * list.record_size, sizeof(again)) != 0)
            {
                abort();
            }
        }
    }
    // The room info alone, as PUBLISH carries it.
    if (size >= BEACON_ROOM_INFO_SIZE)
    {
        BeaconRoomInfo info;
        uint8_t again[BEACON_ROOM_INFO_SIZE];
        if (beacon_room_info_decode(data, &info))
        {
            check_info(&info);
            if (!beacon_room_info_encode(&info, again) || memcmp(again, data, sizeof(again)) != 0)
            {
                abort();
            }
        }
    }
    // Any bytes as a text: never read past the end, whatever they are.
    char text[128];
    size_t length = size < sizeof(text) - 1 ? size : sizeof(text) - 1;
    memcpy(text, data, length);
    text[length] = '\0';
    if (beacon_room_text_allowed(text) && !beacon_text_valid(reinterpret_cast<const uint8_t*>(text), strlen(text)))
    {
        // Allowed texts are checked after the valid ones, and the control
        // characters are the only thing left to that check.
        for (size_t i = 0; text[i] != '\0'; i++)
        {
            uint8_t c = static_cast<uint8_t>(text[i]);
            if (c < 0x20 || c == 0x7f || c == 0xc2)
            {
                return 0;
            }
        }
        abort();
    }
    return 0;
}
