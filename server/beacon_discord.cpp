// beacon_discord: see beacon_discord.h.

#include "beacon_discord.h"

#include "beacon_log.h"
#include "beacon_net.h"

#include <cerrno>
#include <cinttypes>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

static constexpr char STATE_HEAD[] = "beacon-discord 1\n";
static constexpr int EMBED_COLOR = 0xFFC93C;     // the sites' accent

// ---------------------------------------------------------------------------
// The webhook's address
// ---------------------------------------------------------------------------

static bool is_digit(char c)
{
    return c >= '0' && c <= '9';
}

// The digits at `text` (1 to `max`), or 0.
static size_t digits_at(const char* text, size_t max)
{
    size_t count = 0;
    while (is_digit(text[count]))
    {
        count++;
    }
    return count <= max ? count : 0;
}

static const char* after_prefix(const char* text, const char* prefix)
{
    size_t size = strlen(prefix);
    return strncmp(text, prefix, size) == 0 ? text + size : nullptr;
}

bool beacon_discord_webhook_valid(const char* url)
{
    static const char* HOSTS[] = {"https://discord.com/api/", "https://discordapp.com/api/",
                                  "https://ptb.discord.com/api/", "https://canary.discord.com/api/"};
    if (strlen(url) > BEACON_DISCORD_MAX_WEBHOOK)
    {
        return false;
    }
    const char* rest = nullptr;
    for (const char* host : HOSTS)
    {
        rest = rest != nullptr ? rest : after_prefix(url, host);
    }
    if (rest == nullptr)
    {
        return false;
    }
    if (rest[0] == 'v')
    {
        size_t version = digits_at(rest + 1, 2);
        if (version == 0 || rest[1 + version] != '/')
        {
            return false;
        }
        rest += version + 2;
    }
    rest = after_prefix(rest, "webhooks/");
    if (rest == nullptr)
    {
        return false;
    }
    size_t id = digits_at(rest, BEACON_DISCORD_MAX_ID);
    if (id == 0 || rest[id] != '/')
    {
        return false;
    }
    const char* token = rest + id + 1;
    size_t size = 0;
    while (is_digit(token[size]) || (token[size] >= 'a' && token[size] <= 'z') ||
           (token[size] >= 'A' && token[size] <= 'Z') || token[size] == '-' || token[size] == '_')
    {
        size++;
    }
    return size >= 16 && token[size] == '\0';
}

bool beacon_discord_read_webhook(const char* path, char* out, size_t capacity)
{
    out[0] = '\0';
    FILE* file = fopen(path, "re");
    if (file == nullptr)
    {
        beacon_log(BeaconLogLevel::error, "the Discord webhook's file can't be read: %s", strerror(errno));
        return false;
    }
    char text[BEACON_DISCORD_MAX_WEBHOOK + 8];
    size_t size = fread(text, 1, sizeof(text) - 1, file);
    fclose(file);
    while (size > 0 && (text[size - 1] == '\n' || text[size - 1] == '\r' || text[size - 1] == ' '))
    {
        size--;
    }
    text[size] = '\0';
    if (size >= capacity || strlen(text) != size || !beacon_discord_webhook_valid(text))
    {
        beacon_log(BeaconLogLevel::error, "the Discord webhook's file doesn't hold a Discord webhook address");
        return false;
    }
    memcpy(out, text, size + 1);
    return true;
}

// ---------------------------------------------------------------------------
// The post
// ---------------------------------------------------------------------------

struct Writer
{
    char* out = nullptr;
    size_t capacity = 0;
    size_t used = 0;
    bool fits = true;
};

static void write_char(Writer* w, char c)
{
    if (w->used + 1 >= w->capacity)
    {
        w->fits = false;
        return;
    }
    w->out[w->used++] = c;
}

static void write_plain(Writer* w, const char* text)
{
    for (size_t i = 0; text[i] != '\0'; i++)
    {
        write_char(w, text[i]);
    }
}

// A stranger's text inside a JSON string and between backticks. It has no
// control characters (beacon_text_valid); a backtick in it would end the span.
static void write_code(Writer* w, const char* text)
{
    write_char(w, '`');
    for (size_t i = 0; text[i] != '\0'; i++)
    {
        char c = text[i] == '`' ? '\'' : text[i];
        if (c == '"' || c == '\\')
        {
            write_char(w, '\\');
        }
        write_char(w, c);
    }
    write_char(w, '`');
}

// What the link says after the token, for the join page: piccolo's modes only.
static const char* link_mode(BeaconRoomMode mode)
{
    switch (mode)
    {
        case BeaconRoomMode::ROLLBACK:
            return "&m=rollback&c=";
        case BeaconRoomMode::LINK_CABLE:
            return "&m=cable&c=";
        case BeaconRoomMode::LINK:
        case BeaconRoomMode::STREAM:
            break;
    }
    return "&m=link&c=";
}

static const char* mode_sentence(BeaconRoomMode mode)
{
    switch (mode)
    {
        case BeaconRoomMode::STREAM:
            return ". The host's device streams the game to you.";
        case BeaconRoomMode::LINK_CABLE:
            return ". Each player plays their own game, and a link cable joins the consoles.";
        case BeaconRoomMode::LINK:
        case BeaconRoomMode::ROLLBACK:
            break;
    }
    return ". Each player runs their own copy of the game.";
}

size_t beacon_discord_format_post(const BeaconPublicRoom* room, const char* public_url, char* out, size_t capacity)
{
    Writer w;
    w.out = out;
    w.capacity = capacity;
    bool stream = room->info.mode == BeaconRoomMode::STREAM;
    // Our own name, link and address: nothing in them needs escaping.
    write_plain(&w, "{\"embeds\":[{\"title\":\"");
    write_plain(&w, room->name);
    write_plain(&w, "\",\"url\":\"");
    write_plain(&w, public_url);
    write_plain(&w, "/join/");
    write_plain(&w, room->link.room);
    write_plain(&w, "#");
    write_plain(&w, room->link.token);
    if (!stream && room->info.core_id[0] != '\0')
    {
        write_plain(&w, link_mode(room->info.mode));
        write_plain(&w, room->info.core_id);
    }
    write_plain(&w, "\",\"description\":\"Playing ");
    write_code(&w, room->info.title);
    write_plain(&w, " with ");
    write_code(&w, room->info.core_name);
    write_plain(&w, mode_sentence(room->info.mode));
    write_plain(&w, " Ask to join, and the host lets you in.\",\"color\":");
    char color[16];
    snprintf(color, sizeof(color), "%d", EMBED_COLOR);
    write_plain(&w, color);
    write_plain(&w, "}],\"allowed_mentions\":{\"parse\":[]}}");
    if (capacity > 0)
    {
        out[w.fits ? w.used : 0] = '\0';
    }
    return w.fits ? w.used : 0;
}

// ---------------------------------------------------------------------------
// Discord's answer
// ---------------------------------------------------------------------------

// The end of the JSON string that starts at `at` (its opening quote): just
// past its closing quote, or 0 if it never closes.
static size_t string_end(const char* text, size_t size, size_t at)
{
    for (size_t i = at + 1; i < size; i++)
    {
        if (text[i] == '\\')
        {
            i++;
        }
        else if (text[i] == '"')
        {
            return i + 1;
        }
    }
    return 0;
}

static size_t skip_blank(const char* text, size_t size, size_t at)
{
    while (at < size && (text[at] == ' ' || text[at] == '\t' || text[at] == '\n' || text[at] == '\r'))
    {
        at++;
    }
    return at;
}

static void take_id(const char* value, size_t size, char* out)
{
    // "123", quotes included.
    if (size < 3 || size > BEACON_DISCORD_MAX_ID + 2 || value[0] != '"')
    {
        return;
    }
    for (size_t i = 1; i < size - 1; i++)
    {
        if (!is_digit(value[i]))
        {
            return;
        }
    }
    memcpy(out, value + 1, size - 2);
    out[size - 2] = '\0';
}

// Seconds, with decimals ("0.65"), as milliseconds rounded up.
static uint64_t take_seconds(const char* value, size_t size)
{
    uint64_t ms = 0;
    size_t i = 0;
    while (i < size && is_digit(value[i]) && ms <= BEACON_DISCORD_MAX_WAIT_MS)
    {
        ms = ms * 10 + static_cast<uint64_t>(value[i] - '0') * 1000;
        i++;
    }
    if (i < size && value[i] == '.')
    {
        ms += 1000;
    }
    return ms < BEACON_DISCORD_MAX_WAIT_MS ? ms : BEACON_DISCORD_MAX_WAIT_MS;
}

// Finds the outermost object's "id" and "retry_after". This is no JSON
// parser: it only knows where strings end and how deep it is, which is all
// it takes not to be fooled by an "id" in a message's text or in its author.
static void scan_body(const char* text, size_t size, BeaconDiscordResponse* out)
{
    size_t at = skip_blank(text, size, 0);
    if (at >= size || text[at] != '{')
    {
        return;
    }
    uint32_t depth = 0;
    while (at < size)
    {
        char c = text[at];
        if (c == '{' || c == '[')
        {
            depth++;
        }
        else if (c == '}' || c == ']')
        {
            depth--;
            if (depth == 0)
            {
                return;
            }
        }
        if (c != '"')
        {
            at++;
            continue;
        }
        size_t end = string_end(text, size, at);
        if (end == 0)
        {
            return;
        }
        size_t colon = skip_blank(text, size, end);
        if (depth != 1 || colon >= size || text[colon] != ':')
        {
            at = end;
            continue;
        }
        // A key of the outermost object, and its value when that's a string or a number.
        size_t value = skip_blank(text, size, colon + 1);
        size_t value_end = value;
        if (value < size && text[value] == '"')
        {
            value_end = string_end(text, size, value);
            if (value_end == 0)
            {
                return;
            }
        }
        else
        {
            while (value_end < size && (is_digit(text[value_end]) || text[value_end] == '.'))
            {
                value_end++;
            }
        }
        size_t key_size = end - at;
        if (key_size == 4 && memcmp(text + at, "\"id\"", 4) == 0)
        {
            take_id(text + value, value_end - value, out->id);
        }
        else if (key_size == 13 && memcmp(text + at, "\"retry_after\"", 13) == 0)
        {
            out->retry_after_ms = take_seconds(text + value, value_end - value);
        }
        at = value_end;
    }
}

bool beacon_discord_parse_response(const uint8_t* data, size_t size, BeaconDiscordResponse* out)
{
    *out = BeaconDiscordResponse{};
    const char* text = reinterpret_cast<const char*>(data);
    if (size < 4 || text[size - 4] != '\n' || !is_digit(text[size - 3]) || !is_digit(text[size - 2]) ||
        !is_digit(text[size - 1]))
    {
        return false;
    }
    out->status = static_cast<uint32_t>(text[size - 3] - '0') * 100 +
                  static_cast<uint32_t>(text[size - 2] - '0') * 10 + static_cast<uint32_t>(text[size - 1] - '0');
    scan_body(text, size - 4, out);
    return true;
}

// ---------------------------------------------------------------------------
// The state file
// ---------------------------------------------------------------------------

bool beacon_discord_parse_state(const char* text, size_t size, BeaconDiscordPost* posts, uint32_t capacity,
                                uint32_t* count)
{
    *count = 0;
    static constexpr size_t HEAD = sizeof(STATE_HEAD) - 1;
    if (size < HEAD || memcmp(text, STATE_HEAD, HEAD) != 0)
    {
        return false;
    }
    uint32_t found = 0;
    size_t at = HEAD;
    while (at < size)
    {
        size_t digits = 0;
        const char* line = text + at;
        size_t left = size - at;
        bool good = left > BEACON_LINK_ROOM_SIZE + 2 && line[BEACON_LINK_ROOM_SIZE] == ' ' && found < capacity;
        for (size_t i = 0; good && i < BEACON_LINK_ROOM_SIZE; i++)
        {
            good = (line[i] >= 'a' && line[i] <= 'z') || (line[i] >= '2' && line[i] <= '7');
        }
        const char* id = line + BEACON_LINK_ROOM_SIZE + 1;
        while (good && BEACON_LINK_ROOM_SIZE + 1 + digits < left && is_digit(id[digits]))
        {
            digits++;
        }
        good = good && digits >= 1 && digits <= BEACON_DISCORD_MAX_ID && BEACON_LINK_ROOM_SIZE + 1 + digits < left &&
               id[digits] == '\n';
        if (!good)
        {
            return false;
        }
        posts[found] = BeaconDiscordPost{};
        posts[found].used = 1;
        memcpy(posts[found].room, line, BEACON_LINK_ROOM_SIZE);
        memcpy(posts[found].message_id, id, digits);
        found++;
        at += BEACON_LINK_ROOM_SIZE + 1 + digits + 1;
    }
    *count = found;
    return true;
}

void beacon_discord_format_state(const BeaconDiscord* discord, std::string* out)
{
    *out = STATE_HEAD;
    for (const BeaconDiscordPost& post : discord->posts)
    {
        if (post.used != 0 && post.message_id[0] != '\0')
        {
            *out += post.room;
            *out += ' ';
            *out += post.message_id;
            *out += '\n';
        }
    }
}

static void save_state(BeaconDiscord* discord)
{
    if (discord->config.state_path == nullptr)
    {
        return;
    }
    beacon_discord_format_state(discord, &discord->text);
    std::string temp = std::string(discord->config.state_path) + ".tmp";
    FILE* file = fopen(temp.c_str(), "we");
    bool ok = file != nullptr && fwrite(discord->text.data(), 1, discord->text.size(), file) == discord->text.size();
    ok = file != nullptr && fclose(file) == 0 && ok;
    if (!ok || rename(temp.c_str(), discord->config.state_path) != 0)
    {
        beacon_log(BeaconLogLevel::warning, "%s can't be written: %s", discord->config.state_path, strerror(errno));
    }
}

static void load_state(BeaconDiscord* discord, uint64_t now_ms)
{
    FILE* file = fopen(discord->config.state_path, "re");
    if (file == nullptr)
    {
        return;     // the first start
    }
    static char text[BEACON_DISCORD_MAX_STATE + 1];
    size_t size = fread(text, 1, sizeof(text), file);
    fclose(file);
    uint32_t count = 0;
    if (size > BEACON_DISCORD_MAX_STATE ||
        !beacon_discord_parse_state(text, size, discord->posts, BEACON_DISCORD_MAX_POSTS, &count))
    {
        // It may have filled in some posts before the bad line.
        for (BeaconDiscordPost& post : discord->posts)
        {
            post = BeaconDiscordPost{};
        }
        beacon_log(BeaconLogLevel::warning, "%s isn't a list of Discord posts: ignored", discord->config.state_path);
        return;
    }
    for (uint32_t i = 0; i < count; i++)
    {
        discord->posts[i].gone_ms = now_ms;
    }
}

// ---------------------------------------------------------------------------
// curl
// ---------------------------------------------------------------------------

// A line of curl's config: name = "value".
static void config_line(std::string* out, const char* name, const char* value)
{
    *out += name;
    *out += " = \"";
    for (size_t i = 0; value[i] != '\0'; i++)
    {
        if (value[i] == '"' || value[i] == '\\')
        {
            *out += '\\';
        }
        *out += value[i];
    }
    *out += "\"\n";
}

static void close_open(int fd)
{
    if (fd >= 0)
    {
        close(fd);
    }
}

// Starts curl with discord->text as its config. Everything it needs fits the
// pipe, so it's written before curl exists and nothing here ever waits.
static bool start_curl(BeaconDiscord* discord, uint64_t now_ms)
{
    int input[2] = {-1, -1};
    int output[2] = {-1, -1};
    bool ok = pipe2(input, O_CLOEXEC) == 0 && pipe2(output, O_CLOEXEC) == 0 &&
              fcntl(input[1], F_SETFL, O_NONBLOCK) == 0 && fcntl(output[0], F_SETFL, O_NONBLOCK) == 0;
    ok = ok && write(input[1], discord->text.data(), discord->text.size()) ==
                   static_cast<ssize_t>(discord->text.size());
    discord->text.assign(discord->text.size(), '\0');   // it had the address
    pid_t child = -1;
    if (ok)
    {
        posix_spawn_file_actions_t actions;
        posix_spawnattr_t attributes;
        posix_spawn_file_actions_init(&actions);
        posix_spawnattr_init(&attributes);
        posix_spawn_file_actions_adddup2(&actions, input[0], STDIN_FILENO);
        posix_spawn_file_actions_adddup2(&actions, output[1], STDOUT_FILENO);
        posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
        // The server blocks SIGINT and SIGTERM for its signalfd; curl shouldn't.
        sigset_t none;
        sigemptyset(&none);
        posix_spawnattr_setsigmask(&attributes, &none);
        posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETSIGMASK);
        // -q first: no .curlrc. The strings are never written to.
        char quiet[] = "-q";
        char config[] = "--config";
        char from_input[] = "-";
        char name[] = "curl";
        char* arguments[] = {name, quiet, config, from_input, nullptr};
        char* environment[] = {nullptr};
        int error = posix_spawnp(&child, discord->config.curl, &actions, &attributes, arguments, environment);
        posix_spawn_file_actions_destroy(&actions);
        posix_spawnattr_destroy(&attributes);
        ok = error == 0;
        if (!ok)
        {
            beacon_log(BeaconLogLevel::error, "Discord: curl can't be started: %s", strerror(error));
        }
    }
    close_open(input[0]);
    close_open(input[1]);
    close_open(output[1]);
    if (!ok)
    {
        close_open(output[0]);
        return false;
    }
    discord->child = child;
    discord->response_fd = output[0];
    discord->response_size = 0;
    discord->request_ms = now_ms;
    return true;
}

static void post_answered(BeaconDiscord* discord, BeaconDiscordPost* post, const BeaconDiscordResponse* answer,
                          bool sent);
static void delete_answered(BeaconDiscord* discord, BeaconDiscordPost* post, const BeaconDiscordResponse* answer);

static void start_request(BeaconDiscord* discord, BeaconDiscordRequest request, uint32_t index, const char* body,
                          uint64_t now_ms)
{
    BeaconDiscordPost* post = &discord->posts[index];
    std::string url = discord->config.webhook;
    if (request == BeaconDiscordRequest::POST)
    {
        url += "?wait=true";    // or there's no message id in the answer
    }
    else
    {
        url += "/messages/";
        url += post->message_id;
    }
    std::string* text = &discord->text;
    text->clear();
    config_line(text, "url", url.c_str());
    url.assign(url.size(), '\0');
    config_line(text, "request", request == BeaconDiscordRequest::POST ? "POST" : "DELETE");
    config_line(text, "user-agent", "DiscordBot (https://github.com/multitap-org/multitap-beacon, 1)");
    if (request == BeaconDiscordRequest::POST)
    {
        config_line(text, "header", "Content-Type: application/json");
        config_line(text, "data-raw", body);
    }
    *text += "proto = \"=https\"\nmax-time = 20\nsilent\nwrite-out = \"\\n%{http_code}\"\n";
    post->tries++;
    discord->next_request_ms = now_ms + BEACON_DISCORD_SPACING_MS;
    post->next_try_ms = now_ms + BEACON_DISCORD_RETRY_MS;
    if (start_curl(discord, now_ms))
    {
        discord->request = request;
        discord->request_post = index;
        return;
    }
    // Counted like an answer that never came, so it isn't tried for ever.
    BeaconDiscordResponse none;
    if (request == BeaconDiscordRequest::POST)
    {
        post_answered(discord, post, &none, false);
    }
    else
    {
        delete_answered(discord, post, &none);
    }
}

// ---------------------------------------------------------------------------
// The answers
// ---------------------------------------------------------------------------

static void turn_off(BeaconDiscord* discord, uint32_t status)
{
    discord->off = true;
    beacon_log(BeaconLogLevel::error,
               "Discord doesn't take the webhook (HTTP %" PRIu32 "): no more posts until beacon starts again", status);
}

static void post_answered(BeaconDiscord* discord, BeaconDiscordPost* post, const BeaconDiscordResponse* answer,
                          bool sent)
{
    if (answer->status >= 200 && answer->status < 300 && answer->id[0] != '\0')
    {
        memcpy(post->message_id, answer->id, sizeof(post->message_id));
        post->tries = 0;
        post->next_try_ms = 0;
        discord->posted++;
        save_state(discord);
        return;
    }
    if (answer->status == 401 || answer->status == 403 || answer->status == 404)
    {
        turn_off(discord, answer->status);
        return;
    }
    bool again = answer->status == 429 || answer->status >= 500 || !sent;
    if (!again || post->tries >= BEACON_DISCORD_TRIES)
    {
        // Without an answer the message may be there all the same: a second
        // one would be worse than one that stays.
        post->given_up = 1;
        beacon_log(BeaconLogLevel::warning, "Discord: a room wasn't posted (HTTP %" PRIu32 ")", answer->status);
    }
}

static void delete_answered(BeaconDiscord* discord, BeaconDiscordPost* post, const BeaconDiscordResponse* answer)
{
    bool gone = (answer->status >= 200 && answer->status < 300) || answer->status == 404;
    bool refused = answer->status == 401 || answer->status == 403;
    if (!gone && !refused && post->tries < BEACON_DISCORD_TRIES)
    {
        return;     // next_try_ms is set
    }
    if (gone)
    {
        discord->deleted++;
    }
    else
    {
        beacon_log(BeaconLogLevel::warning, "Discord: a closed room's post couldn't be deleted (HTTP %" PRIu32 ")",
                   answer->status);
    }
    post->message_id[0] = '\0';
    post->tries = 0;
    post->next_try_ms = 0;
    save_state(discord);
}

// curl's exit codes for "nothing reached Discord": no name, no connection, no TLS.
static bool curl_sent_nothing(int status)
{
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    return code == 5 || code == 6 || code == 7 || code == 35 || code == 60 || code == 127;
}

static void finish_request(BeaconDiscord* discord, int status, uint64_t now_ms)
{
    BeaconDiscordRequest request = discord->request;
    BeaconDiscordPost* post = &discord->posts[discord->request_post];
    close(discord->response_fd);
    discord->response_fd = -1;
    discord->child = -1;
    discord->request = BeaconDiscordRequest::NONE;
    BeaconDiscordResponse answer;
    beacon_discord_parse_response(discord->response, discord->response_size, &answer);
    if (answer.status == 429)
    {
        // The whole webhook waits, not only this post.
        uint64_t until = now_ms + answer.retry_after_ms + BEACON_DISCORD_SPACING_MS;
        discord->next_request_ms = until;
        post->next_try_ms = until;
    }
    if (request == BeaconDiscordRequest::POST)
    {
        post_answered(discord, post, &answer, !curl_sent_nothing(status));
    }
    else
    {
        delete_answered(discord, post, &answer);
    }
}

// Reads what curl wrote. When curl is done (or took too long), finishes the request.
static void poll_request(BeaconDiscord* discord, uint64_t now_ms)
{
    bool over = now_ms - discord->request_ms >= BEACON_DISCORD_CURL_MS;
    bool ended = false;
    while (!ended && !over)
    {
        // An answer that fills the buffer is one Discord wouldn't give.
        size_t left = sizeof(discord->response) - discord->response_size;
        ssize_t got = left > 0 ? read(discord->response_fd, discord->response + discord->response_size, left) : 0;
        if (left == 0)
        {
            over = true;
        }
        else if (got > 0)
        {
            discord->response_size += static_cast<uint32_t>(got);
        }
        else if (got < 0 && errno == EINTR)
        {
            continue;
        }
        else if (got < 0 && errno == EAGAIN)
        {
            return;
        }
        else
        {
            ended = true;
        }
    }
    int status = 0;
    if (over)
    {
        kill(discord->child, SIGKILL);
        discord->response_size = 0;
    }
    pid_t reaped = waitpid(discord->child, &status, over ? 0 : WNOHANG);
    if (reaped == 0)
    {
        return;     // its output is closed, it's about to exit: the next tick
    }
    finish_request(discord, reaped < 0 ? -1 : status, now_ms);
}

// ---------------------------------------------------------------------------
// Rooms and posts
// ---------------------------------------------------------------------------

static BeaconDiscordPost* post_of(BeaconDiscord* discord, const char* room)
{
    for (BeaconDiscordPost& post : discord->posts)
    {
        if (post.used != 0 && strcmp(post.room, room) == 0)
        {
            return &post;
        }
    }
    return nullptr;
}

static BeaconDiscordPost* post_free(BeaconDiscord* discord)
{
    for (BeaconDiscordPost& post : discord->posts)
    {
        if (post.used == 0)
        {
            return &post;
        }
    }
    return nullptr;
}

static bool post_busy(const BeaconDiscord* discord, const BeaconDiscordPost* post)
{
    return discord->request != BeaconDiscordRequest::NONE && post == &discord->posts[discord->request_post];
}

static void follow_rooms(BeaconDiscord* discord, const BeaconSignal* signal, uint64_t now_ms)
{
    bool was_listed[BEACON_DISCORD_MAX_POSTS] = {};
    for (uint32_t i = 0; i < BEACON_DISCORD_MAX_POSTS; i++)
    {
        was_listed[i] = discord->posts[i].listed != 0;
        discord->posts[i].listed = 0;
    }
    for (uint32_t i = 0; i < signal->public_rooms.size(); i++)
    {
        const BeaconPublicRoom* room = &signal->public_rooms[i];
        if (room->used == 0)
        {
            continue;
        }
        BeaconDiscordPost* post = post_of(discord, room->link.room);
        if (post == nullptr)
        {
            post = post_free(discord);
            if (post == nullptr)
            {
                continue;   // many deletions are waiting: a later tick
            }
            *post = BeaconDiscordPost{};
            post->used = 1;
            memcpy(post->room, room->link.room, sizeof(post->room));
        }
        post->listed = 1;
    }
    for (uint32_t i = 0; i < BEACON_DISCORD_MAX_POSTS; i++)
    {
        BeaconDiscordPost* post = &discord->posts[i];
        if (post->used == 0 || post->listed != 0)
        {
            continue;
        }
        if (was_listed[i])
        {
            post->gone_ms = now_ms;
        }
        if (post->message_id[0] == '\0' && !post_busy(discord, post))
        {
            *post = BeaconDiscordPost{};
        }
    }
}

// The next thing to ask Discord, deletions first.
static void next_request(BeaconDiscord* discord, const BeaconSignal* signal, uint64_t now_ms)
{
    for (uint32_t i = 0; i < BEACON_DISCORD_MAX_POSTS; i++)
    {
        BeaconDiscordPost* post = &discord->posts[i];
        if (post->used != 0 && post->listed == 0 && post->message_id[0] != '\0' && now_ms >= post->next_try_ms &&
            now_ms - post->gone_ms >= BEACON_DISCORD_DELETE_AFTER_MS)
        {
            start_request(discord, BeaconDiscordRequest::DELETE, i, nullptr, now_ms);
            return;
        }
    }
    for (uint32_t i = 0; i < BEACON_DISCORD_MAX_POSTS && !discord->off; i++)
    {
        BeaconDiscordPost* post = &discord->posts[i];
        if (post->used == 0 || post->listed == 0 || post->given_up != 0 || post->message_id[0] != '\0' ||
            now_ms < post->next_try_ms)
        {
            continue;
        }
        const BeaconPublicRoom* room = beacon_signal_public_room(signal, post->room);
        if (room == nullptr || now_ms - room->opened_ms < BEACON_DISCORD_POST_AFTER_MS)
        {
            continue;
        }
        char body[BEACON_DISCORD_MAX_BODY];
        if (beacon_discord_format_post(room, discord->config.public_url, body, sizeof(body)) == 0)
        {
            post->given_up = 1;     // (the fields' sizes make it fit)
            continue;
        }
        start_request(discord, BeaconDiscordRequest::POST, i, body, now_ms);
        return;
    }
}

void beacon_discord_open(BeaconDiscord* discord, const BeaconDiscordConfig* config, uint64_t now_ms)
{
    discord->config = *config;
    if (config->state_path != nullptr)
    {
        load_state(discord, now_ms);
    }
}

void beacon_discord_tick(BeaconDiscord* discord, const BeaconSignal* signal, uint64_t now_ms)
{
    if (discord->request != BeaconDiscordRequest::NONE)
    {
        poll_request(discord, now_ms);
    }
    follow_rooms(discord, signal, now_ms);
    if (discord->request == BeaconDiscordRequest::NONE && now_ms >= discord->next_request_ms)
    {
        next_request(discord, signal, now_ms);
    }
}

void beacon_discord_close(BeaconDiscord* discord)
{
    static constexpr uint32_t WAITS = 30;       // of 100 ms: `docker stop` waits 10 s
    for (uint32_t i = 0; i < WAITS && discord->request != BeaconDiscordRequest::NONE; i++)
    {
        pollfd wait = {.fd = discord->response_fd, .events = POLLIN, .revents = 0};
        poll(&wait, 1, 100);
        poll_request(discord, beacon_now_ms());
    }
    if (discord->request != BeaconDiscordRequest::NONE)
    {
        kill(discord->child, SIGKILL);
        waitpid(discord->child, nullptr, 0);
        close(discord->response_fd);
        discord->response_fd = -1;
        discord->child = -1;
        discord->request = BeaconDiscordRequest::NONE;
    }
    memset(discord->config.webhook, 0, sizeof(discord->config.webhook));
}
