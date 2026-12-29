#pragma once

// beacon_discord: posts each public room on a Discord channel through a
// webhook, and deletes the post when the room is gone (PROTOCOL.md, "Public
// rooms").
//
// The webhook's address is a secret: whoever has it can post there. It comes
// from the environment or a file, and never appears in a log line, an error
// or a command line.
//
// Outgoing HTTPS: one `curl` child process per request, one at a time. The
// server has no TLS library, no certificates and no DNS code, and this keeps
// it so: an update of the image updates curl, and nothing Discord answers is
// read in here but the few bytes beacon_discord_parse_response takes. curl
// gets everything through its standard input (--config -), an empty
// environment and no file of ours. It isn't on the way of anything else: the
// server's loop only starts it and looks once a second whether it's done.
//
// A room's name is ours, and its title and core are strangers' text: they go
// between backticks, where Discord makes neither links, mentions nor styles,
// and allowed_mentions is empty whatever they say.

#include "beacon_signal.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <sys/types.h>

constexpr uint32_t BEACON_DISCORD_MAX_WEBHOOK = 256;
constexpr uint32_t BEACON_DISCORD_MAX_ID = 20;              // a message id: a 64-bit number in decimal
constexpr uint32_t BEACON_DISCORD_MAX_POSTS = 2 * BEACON_PUBLIC_ROOMS_LIMIT;    // rooms listed, and gone ones to delete
constexpr uint32_t BEACON_DISCORD_MAX_BODY = 2048;          // of a post
constexpr uint32_t BEACON_DISCORD_MAX_RESPONSE = 16 * 1024;
constexpr uint32_t BEACON_DISCORD_MAX_STATE = 8 * 1024;     // the state file
constexpr uint64_t BEACON_DISCORD_POST_AFTER_MS = 20000;    // a room opened by mistake is gone by then
constexpr uint64_t BEACON_DISCORD_DELETE_AFTER_MS = 60000;  // a host whose network changed is back by then
constexpr uint64_t BEACON_DISCORD_SPACING_MS = 2500;        // between requests: a webhook takes 30 a minute
constexpr uint64_t BEACON_DISCORD_RETRY_MS = 30000;
constexpr uint64_t BEACON_DISCORD_CURL_MS = 30000;          // curl stops by itself at 20 s
constexpr uint64_t BEACON_DISCORD_MAX_WAIT_MS = 600000;     // the longest wait Discord may ask for
constexpr uint32_t BEACON_DISCORD_TRIES = 5;

struct BeaconDiscordConfig
{
    char webhook[BEACON_DISCORD_MAX_WEBHOOK + 1] = {};
    char public_url[BEACON_MAX_PUBLIC_URL + 1] = {};        // the links' scheme and host
    const char* state_path = nullptr;                       // nullptr: posts from before a restart stay
    const char* curl = "curl";                              // the program (tests have one of their own)
};

enum class BeaconDiscordRequest : uint8_t
{
    NONE,
    POST,
    DELETE,
};

struct BeaconDiscordPost
{
    uint8_t used = 0;
    uint8_t listed = 0;                     // its room is on the list now
    uint8_t given_up = 0;                   // no more tries to post it
    char room[BEACON_LINK_ROOM_SIZE + 1] = {};
    char message_id[BEACON_DISCORD_MAX_ID + 1] = {};    // "" until it's posted
    uint32_t tries = 0;                     // of the request it waits for
    uint64_t gone_ms = 0;                   // since when it isn't listed
    uint64_t next_try_ms = 0;
};

struct BeaconDiscord
{
    BeaconDiscordConfig config = {};
    BeaconDiscordPost posts[BEACON_DISCORD_MAX_POSTS] = {};
    bool off = false;                       // Discord doesn't know the webhook any more
    uint64_t next_request_ms = 0;
    // The request going on.
    BeaconDiscordRequest request = BeaconDiscordRequest::NONE;
    uint32_t request_post = 0;
    pid_t child = -1;
    int response_fd = -1;
    uint64_t request_ms = 0;
    uint32_t response_size = 0;
    uint8_t response[BEACON_DISCORD_MAX_RESPONSE] = {};
    std::string text;                       // reused: curl's config, the state file
    uint64_t posted = 0;                    // since start
    uint64_t deleted = 0;
};

// What curl gave back: Discord's body, a newline and the HTTP status ("000"
// when there was no answer).
struct BeaconDiscordResponse
{
    uint32_t status = 0;
    char id[BEACON_DISCORD_MAX_ID + 1] = {};    // the body's "id", "" without one
    uint64_t retry_after_ms = 0;                // the body's "retry_after"
};

// Exactly https://discord.com/api/webhooks/<number>/<token>, also with
// discordapp.com, ptb. or canary. in front, and /api/v<number>.
bool beacon_discord_webhook_valid(const char* url);
// Reads the address from a file with one line. False without a good one; the
// log says why, never what's in the file.
bool beacon_discord_read_webhook(const char* path, char* out, size_t capacity);

// The JSON of a room's post. Returns its length, or 0 if it doesn't fit.
size_t beacon_discord_format_post(const BeaconPublicRoom* room, const char* public_url, char* out, size_t capacity);

// False if `data` isn't what curl gives back.
bool beacon_discord_parse_response(const uint8_t* data, size_t size, BeaconDiscordResponse* out);

// The state file: a line "beacon-discord 1", then "<room> <message id>" per
// post. Strict: any other text gives no posts and false.
bool beacon_discord_parse_state(const char* text, size_t size, BeaconDiscordPost* posts, uint32_t capacity,
                                uint32_t* count);
void beacon_discord_format_state(const BeaconDiscord* discord, std::string* out);

// Reads the state file. Its rooms count as gone since now, so their posts go
// in a minute unless their hosts publish again.
void beacon_discord_open(BeaconDiscord* discord, const BeaconDiscordConfig* config, uint64_t now_ms);
// Once a second: compares the posts with the list, and starts or finishes a request.
void beacon_discord_tick(BeaconDiscord* discord, const BeaconSignal* signal, uint64_t now_ms);
// Waits a moment for the request going on, so that a message just posted is
// in the state file.
void beacon_discord_close(BeaconDiscord* discord);
