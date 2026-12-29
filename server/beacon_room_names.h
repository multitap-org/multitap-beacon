#pragma once

// beacon_room_names: the made-up names of the public rooms (PROTOCOL.md,
// "Public rooms"), two words with the same initial like Ubuntu's releases:
// "Lively Lynx". The server picks them, never the host, so a name can't
// carry anything (Andrés, 2026-12-28).

#include "beacon_wire.h"

#include <cstdint>

// How many names there are: beacon_room_name takes 0 to this - 1.
uint32_t beacon_room_name_count();

// Name number `index` into `out` (BEACON_ROOM_MAX_NAME + 1 bytes).
void beacon_room_name(uint32_t index, char* out);

// The number a room starts from: always the same for the same meeting id.
uint32_t beacon_room_name_first(const BeaconId* meeting);
