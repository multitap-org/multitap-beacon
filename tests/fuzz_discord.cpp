// Fuzz target for what beacon_discord reads (libFuzzer entry point;
// fuzz_discord_replay.cpp drives the same function from a plain main()):
// curl's output with Discord's answer, the state file and the webhook's
// address. Never past `size`, a message id is only digits, a state file that
// is accepted is written back the same.

#include "beacon_discord.h"

#include <cstdlib>
#include <cstring>

static bool only_digits(const char* text)
{
    return strspn(text, "0123456789") == strlen(text) && strlen(text) <= BEACON_DISCORD_MAX_ID;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    BeaconDiscordResponse response;
    bool answered = beacon_discord_parse_response(data, size, &response);
    if (!only_digits(response.id) || response.status > 999 || response.retry_after_ms > BEACON_DISCORD_MAX_WAIT_MS ||
        (!answered && (response.id[0] != '\0' || response.status != 0)))
    {
        abort();
    }
    const char* text = reinterpret_cast<const char*>(data);
    static BeaconDiscord discord;
    for (BeaconDiscordPost& post : discord.posts)
    {
        post = BeaconDiscordPost{};
    }
    uint32_t count = 0;
    if (beacon_discord_parse_state(text, size, discord.posts, BEACON_DISCORD_MAX_POSTS, &count))
    {
        std::string again;
        beacon_discord_format_state(&discord, &again);
        if (count > BEACON_DISCORD_MAX_POSTS || again.size() != size || memcmp(again.data(), data, size) != 0)
        {
            abort();
        }
    }
    std::string url(text, size);
    if (beacon_discord_webhook_valid(url.c_str()) &&
        (url.find("discord") == std::string::npos || strpbrk(url.c_str(), "\"\\ \n@?#") != nullptr))
    {
        abort();
    }
    return 0;
}
