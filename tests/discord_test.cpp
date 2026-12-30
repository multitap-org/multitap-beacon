// beacon_discord: the webhook's address, the post's text, Discord's answers,
// the state file, and whole posts through a stand-in for curl (a shell script
// that keeps what it's given and answers what the test says). Nothing here
// ever talks to Discord.

#include "beacon_discord.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

static uint32_t g_failures = 0;

static void check(bool ok, const char* what)
{
    if (!ok)
    {
        fprintf(stderr, "FAIL: %s\n", what);
        g_failures++;
    }
}

static const char WEBHOOK[] = "https://discord.com/api/webhooks/1234567890/not-a-real-token_0123456789";

static void write_file(const std::string& path, const std::string& text)
{
    FILE* file = fopen(path.c_str(), "w");
    if (file == nullptr || fwrite(text.data(), 1, text.size(), file) != text.size() || fclose(file) != 0)
    {
        check(false, "a test file is written");
    }
}

static std::string read_file(const std::string& path)
{
    std::string text;
    FILE* file = fopen(path.c_str(), "r");
    if (file == nullptr)
    {
        return text;
    }
    char buffer[4096];
    size_t got = 0;
    while ((got = fread(buffer, 1, sizeof(buffer), file)) > 0)
    {
        text.append(buffer, got);
    }
    fclose(file);
    return text;
}

static void test_webhook(const std::string& folder)
{
    const char* good[] = {
        WEBHOOK,
        "https://discord.com/api/v10/webhooks/1/abcdefghijklmnopq",
        "https://discordapp.com/api/webhooks/1234567890/abcdefghijklmnopq",
        "https://canary.discord.com/api/webhooks/1234567890/abcdefghijklmnopq",
    };
    for (const char* url : good)
    {
        check(beacon_discord_webhook_valid(url), url);
    }
    const char* bad[] = {
        "",
        "http://discord.com/api/webhooks/1234567890/abcdefghijklmnopq",
        "https://discord.com.example.com/api/webhooks/1234567890/abcdefghijklmnopq",
        "https://discord.com@example.com/api/webhooks/1234567890/abcdefghijklmnopq",
        "https://example.com/api/webhooks/1234567890/abcdefghijklmnopq",
        "https://discord.com/api/webhooks/1234567890/short",
        "https://discord.com/api/webhooks//abcdefghijklmnopq",
        "https://discord.com/api/webhooks/12x/abcdefghijklmnopq",
        "https://discord.com/api/webhooks/1234567890/abcdefghijklmnopq?wait=true",
        "https://discord.com/api/webhooks/1234567890/abcdefghijklmnopq/slack",
        "https://discord.com/api/webhooks/1234567890/abcdefghijklmnopq\"\nurl",
        "https://discord.com/api/v/webhooks/1/abcdefghijklmnopq",
    };
    for (const char* url : bad)
    {
        check(!beacon_discord_webhook_valid(url), "a webhook address that isn't one is refused");
    }
    check(!beacon_discord_webhook_valid((std::string(WEBHOOK) + std::string(300, 'a')).c_str()), "nor a long one");
    std::string path = folder + "/webhook";
    char out[BEACON_DISCORD_MAX_WEBHOOK + 1];
    write_file(path, std::string(WEBHOOK) + "\n");
    check(beacon_discord_read_webhook(path.c_str(), out, sizeof(out)) && strcmp(out, WEBHOOK) == 0,
          "an address from a file, its newline dropped");
    write_file(path, std::string(WEBHOOK) + "\nmore\n");
    check(!beacon_discord_read_webhook(path.c_str(), out, sizeof(out)) && out[0] == '\0', "a file with two lines");
    write_file(path, "");
    check(!beacon_discord_read_webhook(path.c_str(), out, sizeof(out)), "an empty file");
    check(!beacon_discord_read_webhook((folder + "/none").c_str(), out, sizeof(out)), "no file");
}

static BeaconPublicRoom sample_room(uint8_t seed)
{
    BeaconPublicRoom room;
    room.used = 1;
    snprintf(room.link.room, sizeof(room.link.room), "7hqelxhbgx2e%c", 'a' + seed);
    snprintf(room.link.token, sizeof(room.link.token), "abcdefghijklmnopqrstuvwxyz");
    snprintf(room.name, sizeof(room.name), "Lively Lynx");
    room.info.mode = BeaconRoomMode::LINK;
    room.info.player_seats = 2;
    snprintf(room.info.title, sizeof(room.info.title), "Doom");
    snprintf(room.info.core_name, sizeof(room.info.core_name), "PrBoom");
    snprintf(room.info.core_id, sizeof(room.info.core_id), "prboom");
    return room;
}

static void test_post_text()
{
    BeaconPublicRoom room = sample_room(0);
    char out[BEACON_DISCORD_MAX_BODY];
    size_t size = beacon_discord_format_post(&room, "https://beacon.example", out, sizeof(out));
    check(size == strlen(out) &&
              strcmp(out, "{\"embeds\":[{\"title\":\"Lively Lynx\",\"url\":"
                          "\"https://beacon.example/join/7hqelxhbgx2ea#abcdefghijklmnopqrstuvwxyz&m=link&c=prboom\","
                          "\"description\":\"Playing `Doom` with `PrBoom`. Each player runs their own copy of the game. "
                          "Ask to join, and the host lets you in.\",\"color\":16763196}],"
                          "\"allowed_mentions\":{\"parse\":[]}}") == 0,
          "a LINK room's post");
    room.info.mode = BeaconRoomMode::ROLLBACK;
    size = beacon_discord_format_post(&room, "https://beacon.example", out, sizeof(out));
    check(size > 0 && strstr(out, "#abcdefghijklmnopqrstuvwxyz&m=rollback&c=prboom\"") != nullptr,
          "a ROLLBACK room's link says so");
    room.info.mode = BeaconRoomMode::LINK_CABLE;
    size = beacon_discord_format_post(&room, "https://beacon.example", out, sizeof(out));
    check(size > 0 && strstr(out, "#abcdefghijklmnopqrstuvwxyz&m=cable&c=prboom\"") != nullptr &&
              strstr(out, "plays their own game") != nullptr,
          "a LINK_CABLE room's link and post say so");
    room.info.mode = BeaconRoomMode::STREAM;
    snprintf(room.info.title, sizeof(room.info.title), "%s", "@everyone `\" \\ [x](y) <@1>");
    size = beacon_discord_format_post(&room, "https://beacon.example", out, sizeof(out));
    check(size > 0 && strstr(out, "abcdefghijklmnopqrstuvwxyz\",") != nullptr &&
              strstr(out, "Playing `@everyone '\\\" \\\\ [x](y) <@1>` with") != nullptr &&
              strstr(out, "streams the game to you") != nullptr,
          "a STREAM room's post; a hostile title stays inside its backticks and its string");
    memset(room.info.title, '"', 64);
    memset(room.info.core_name, '\\', 64);
    size = beacon_discord_format_post(&room, "https://beacon.example", out, sizeof(out));
    check(size > 0 && size < sizeof(out), "the longest texts fit");
    check(beacon_discord_format_post(&room, "https://beacon.example", out, 100) == 0 && out[0] == '\0',
          "a buffer too small: nothing");
}

static bool parse(const std::string& text, BeaconDiscordResponse* out)
{
    return beacon_discord_parse_response(reinterpret_cast<const uint8_t*>(text.data()), text.size(), out);
}

static void test_answers()
{
    BeaconDiscordResponse r;
    check(parse("{\"type\":0,\"author\":{\"id\":\"111\",\"bot\":true},\"embeds\":[{\"id\":\"222\"}],"
                "\"content\":\"\\\"id\\\":\\\"333\\\"\",\"id\":\"1234567890123456789\",\"x\":{\"id\":\"4\"}}\n200",
                &r) &&
              r.status == 200 && strcmp(r.id, "1234567890123456789") == 0,
          "the message's own id, not its author's or one inside a text");
    check(parse("{\"message\":\"You are being rate limited.\",\"retry_after\":1.5,\"global\":false}\n429", &r) &&
              r.status == 429 && r.retry_after_ms == 2000,
          "how long to wait, rounded up");
    check(parse("{\"retry_after\":99999999999999999999999}\n429", &r) && r.retry_after_ms == BEACON_DISCORD_MAX_WAIT_MS,
          "but not for ever");
    check(parse("\n204", &r) && r.status == 204 && r.id[0] == '\0', "no body");
    check(parse("\n000", &r) && r.status == 0, "no answer at all");
    check(parse("{\"id\":\"12a\"}\n200", &r) && r.id[0] == '\0', "an id that isn't a number is no id");
    check(parse("{\"id\":\"123456789012345678901\"}\n200", &r) && r.id[0] == '\0', "nor one that's too long");
    check(parse("{\"id\":12}\n200", &r) && r.id[0] == '\0', "nor a bare number");
    check(parse("[{\"id\":\"12\"}]\n200", &r) && r.id[0] == '\0', "nor one inside a list");
    check(!parse("", &r) && !parse("200", &r) && !parse("{}200", &r) && !parse("{}\n2x0", &r), "not curl's output");
}

static void test_state()
{
    BeaconDiscord discord;
    std::string text = "beacon-discord 1\n7hqelxhbgx2e3 1234567890123456789\nabcdefghijklm 7\n";
    uint32_t count = 0;
    check(beacon_discord_parse_state(text.data(), text.size(), discord.posts, BEACON_DISCORD_MAX_POSTS, &count) &&
              count == 2 && strcmp(discord.posts[0].room, "7hqelxhbgx2e3") == 0 &&
              strcmp(discord.posts[1].message_id, "7") == 0,
          "a state file");
    std::string again;
    beacon_discord_format_state(&discord, &again);
    check(again == text, "is written back the same");
    const char* bad[] = {"", "beacon-discord 2\n", "beacon-discord 1", "beacon-discord 1\n7hqelxhbgx2e3 12",
                         "beacon-discord 1\n7hqelxhbgx2e3 \n", "beacon-discord 1\n7hqelxhbgx2e3 1/2\n",
                         "beacon-discord 1\n7HQELXHBGX2E3 12\n", "beacon-discord 1\n\n",
                         "beacon-discord 1\n7hqelxhbgx2e3 123456789012345678901\n"};
    for (const char* sample : bad)
    {
        check(!beacon_discord_parse_state(sample, strlen(sample), discord.posts, BEACON_DISCORD_MAX_POSTS, &count) &&
                  count == 0,
              "a state file that isn't one is refused");
    }
    check(!beacon_discord_parse_state(text.data(), text.size(), discord.posts, 1, &count), "nor one with too many posts");
}

// ---------------------------------------------------------------------------
// Whole posts, through a script in curl's place
// ---------------------------------------------------------------------------

struct Stage
{
    BeaconSignal signal;        // only its public_rooms
    BeaconDiscord discord;
    BeaconDiscordConfig config;
    std::string folder;
    std::string curl;
    std::string state;
    uint64_t now = 1000000;
};

// What the stand-in answers: `output` as curl's, and its exit code.
static void answer_with(Stage* s, const std::string& output, int code)
{
    write_file(s->folder + "/answer", output);
    write_file(s->curl, "#!/bin/sh\necho \"$0 $*\" >> '" + s->folder + "/arguments'\nenv > '" + s->folder +
                            "/environment'\ncat > '" + s->folder + "/request'\ncat '" + s->folder +
                            "/answer'\nexit " + std::to_string(code) + "\n");
    chmod(s->curl.c_str(), 0755);
}

static void stage_open(Stage* s, const std::string& folder)
{
    s->folder = folder;
    s->curl = folder + "/curl";
    s->state = folder + "/state";
    unlink(s->state.c_str());
    s->signal.public_rooms.resize(4);
    snprintf(s->config.webhook, sizeof(s->config.webhook), "%s", WEBHOOK);
    snprintf(s->config.public_url, sizeof(s->config.public_url), "https://beacon.example");
    s->config.state_path = s->state.c_str();
    s->config.curl = s->curl.c_str();
    beacon_discord_open(&s->discord, &s->config, s->now);
}

static void tick(Stage* s, uint64_t later_ms)
{
    s->now += later_ms;
    beacon_discord_tick(&s->discord, &s->signal, s->now);
}

// Ticks (without the clock moving) until the request going on is done.
static void finish(Stage* s)
{
    for (int i = 0; i < 500 && s->discord.request != BeaconDiscordRequest::NONE; i++)
    {
        usleep(10000);
        beacon_discord_tick(&s->discord, &s->signal, s->now);
    }
    check(s->discord.request == BeaconDiscordRequest::NONE, "the request ends");
}

static std::string take_request(Stage* s)
{
    std::string text = read_file(s->folder + "/request");
    unlink((s->folder + "/request").c_str());
    return text;
}

static void open_room(Stage* s, uint8_t seed)
{
    s->signal.public_rooms[seed] = sample_room(seed);
    s->signal.public_rooms[seed].opened_ms = s->now;
}

static void close_room(Stage* s, uint8_t seed)
{
    s->signal.public_rooms[seed] = BeaconPublicRoom{};
}

static void test_posting(const std::string& folder)
{
    static Stage s;
    stage_open(&s, folder);
    answer_with(&s, "{\"id\":\"555\"}\n200", 0);
    open_room(&s, 0);
    tick(&s, 1000);
    tick(&s, 18000);
    check(s.discord.request == BeaconDiscordRequest::NONE, "a room isn't posted right away");
    tick(&s, 1000);
    check(s.discord.request == BeaconDiscordRequest::POST, "after 20 s it is");
    finish(&s);
    std::string request = take_request(&s);
    check(request.find(std::string("url = \"") + WEBHOOK + "?wait=true\"\n") == 0 &&
              request.find("request = \"POST\"\n") != std::string::npos &&
              request.find("data-raw = \"{\\\"embeds\\\":[{\\\"title\\\":\\\"Lively Lynx\\\"") != std::string::npos &&
              request.find("proto = \"=https\"\n") != std::string::npos,
          "curl's config has the address and the post");
    check(read_file(folder + "/arguments") == s.curl + " -q --config -\n" ||
              read_file(folder + "/arguments").find(" -q --config -\n") != std::string::npos,
          "its command line has only the options");
    check((read_file(folder + "/arguments") + read_file(folder + "/environment")).find("not-a-real") ==
              std::string::npos,
          "neither it nor the environment has the address");
    check(strcmp(s.discord.posts[0].message_id, "555") == 0 && s.discord.posted == 1, "the message's id is kept");
    check(read_file(s.state) == "beacon-discord 1\n7hqelxhbgx2ea 555\n", "in the state file too");
    tick(&s, 60000);
    check(s.discord.request == BeaconDiscordRequest::NONE, "it's posted once");

    // Gone for a moment, then back: the post stays.
    close_room(&s, 0);
    tick(&s, 1000);
    tick(&s, 40000);
    open_room(&s, 0);
    tick(&s, 1000);
    tick(&s, 60000);
    check(s.discord.request == BeaconDiscordRequest::NONE && strcmp(s.discord.posts[0].message_id, "555") == 0,
          "a host that comes back keeps its post");

    // Gone for good.
    close_room(&s, 0);
    tick(&s, 1000);
    tick(&s, 59000);
    check(s.discord.request == BeaconDiscordRequest::NONE, "not yet");
    answer_with(&s, "\n204", 0);
    tick(&s, 1000);
    check(s.discord.request == BeaconDiscordRequest::DELETE, "a minute after it's gone, the post goes");
    finish(&s);
    request = take_request(&s);
    check(request.find(std::string("url = \"") + WEBHOOK + "/messages/555\"\n") == 0 &&
              request.find("request = \"DELETE\"\n") != std::string::npos &&
              request.find("data-raw") == std::string::npos,
          "a DELETE of that message");
    check(s.discord.deleted == 1 && s.discord.posts[0].used == 0 && read_file(s.state) == "beacon-discord 1\n",
          "and it's forgotten");

    // A room gone before its 20 s is never posted.
    open_room(&s, 1);
    tick(&s, 10000);
    close_room(&s, 1);
    tick(&s, 11000);
    tick(&s, 60000);
    check(s.discord.request == BeaconDiscordRequest::NONE && s.discord.posts[0].used == 0, "a short room: no post");

    // Too fast for Discord: it says how long to wait.
    answer_with(&s, "{\"retry_after\":7.2}\n429", 0);
    open_room(&s, 1);
    open_room(&s, 2);
    tick(&s, 1000);
    tick(&s, 19000);
    check(s.discord.request == BeaconDiscordRequest::POST, "two rooms, one request at a time");
    finish(&s);
    tick(&s, 8000);
    check(s.discord.request == BeaconDiscordRequest::NONE, "429: nobody posts for a while");
    answer_with(&s, "{\"id\":\"556\"}\n200", 0);
    tick(&s, 3000);
    check(s.discord.request == BeaconDiscordRequest::POST, "then it goes on");
    finish(&s);
    tick(&s, 1000);
    check(s.discord.request == BeaconDiscordRequest::NONE, "with a pause between requests");
    answer_with(&s, "{\"id\":\"557\"}\n200", 0);
    tick(&s, 2000);
    finish(&s);
    check(s.discord.posted == 3, "both are posted");

    // A restart: the file's posts are deleted unless their hosts come back.
    beacon_discord_close(&s.discord);
    s.discord = BeaconDiscord{};
    snprintf(s.config.webhook, sizeof(s.config.webhook), "%s", WEBHOOK);
    beacon_discord_open(&s.discord, &s.config, s.now);
    close_room(&s, 1);
    tick(&s, 30000);
    answer_with(&s, "{\"message\":\"Unknown Message\",\"code\":10008}\n404", 0);
    tick(&s, 30000);
    check(s.discord.request == BeaconDiscordRequest::DELETE, "after a restart, the post of a room that's gone goes");
    finish(&s);
    check(s.discord.deleted == 1 && read_file(s.state).find("7hqelxhbgx2ec") != std::string::npos &&
              read_file(s.state).find("7hqelxhbgx2eb") == std::string::npos,
          "a message somebody deleted already counts; the other room's post stays");
    tick(&s, 60000);
    check(s.discord.request == BeaconDiscordRequest::NONE, "nothing else to do");

    // No network: tried again, a few times.
    answer_with(&s, "\n000", 6);
    open_room(&s, 0);
    tick(&s, 1000);
    for (uint32_t i = 0; i < BEACON_DISCORD_TRIES; i++)
    {
        tick(&s, BEACON_DISCORD_RETRY_MS);
        check(s.discord.request == BeaconDiscordRequest::POST, "no connection: another try");
        finish(&s);
    }
    tick(&s, BEACON_DISCORD_RETRY_MS);
    check(s.discord.request == BeaconDiscordRequest::NONE, "and then no more");
    close_room(&s, 0);
    tick(&s, 1000);

    // An answer that never came: the message may be there, so no second one.
    answer_with(&s, "\n000", 28);
    open_room(&s, 1);
    tick(&s, 1000);
    tick(&s, 20000);
    finish(&s);
    tick(&s, 2 * BEACON_DISCORD_RETRY_MS);
    check(s.discord.request == BeaconDiscordRequest::NONE, "a timeout isn't tried again");
    close_room(&s, 1);
    tick(&s, 1000);

    // A flood instead of an answer, and a curl that hangs.
    answer_with(&s, std::string(BEACON_DISCORD_MAX_RESPONSE + 4096, 'x') + "\n200", 0);
    open_room(&s, 1);
    tick(&s, 1000);
    tick(&s, 20000);
    finish(&s);
    check(s.discord.posts[0].message_id[0] == '\0', "an endless answer is cut");
    close_room(&s, 1);
    tick(&s, 1000);
    write_file(s.curl, "#!/bin/sh\nexec sleep 60\n");
    open_room(&s, 1);
    tick(&s, 1000);
    tick(&s, 20000);
    check(s.discord.request == BeaconDiscordRequest::POST, "a curl that hangs");
    tick(&s, BEACON_DISCORD_CURL_MS);
    check(s.discord.child == -1, "is killed");
    close_room(&s, 1);
    tick(&s, 1000);

    // The webhook was deleted: no more posts.
    answer_with(&s, "{\"message\":\"Unknown Webhook\",\"code\":10015}\n404", 0);
    open_room(&s, 1);
    tick(&s, 1000);
    tick(&s, 20000);
    finish(&s);
    check(s.discord.off, "Discord doesn't know the webhook");
    tick(&s, 10 * BEACON_DISCORD_RETRY_MS);
    check(s.discord.request == BeaconDiscordRequest::NONE, "nothing is posted any more");
    beacon_discord_close(&s.discord);
    check(s.discord.config.webhook[0] == '\0', "closed: the address is forgotten");

    // No curl at all: a try, and no crash.
    s.discord = BeaconDiscord{};
    s.config.curl = "/nonexistent/curl";
    s.config.state_path = nullptr;
    beacon_discord_open(&s.discord, &s.config, s.now);
    for (uint32_t i = 0; i < BEACON_DISCORD_TRIES + 1; i++)
    {
        tick(&s, BEACON_DISCORD_RETRY_MS);
    }
    check(s.discord.request == BeaconDiscordRequest::NONE && s.discord.posts[0].given_up == 1, "no curl: it gives up");
    beacon_discord_close(&s.discord);
}

int main()
{
    char folder[] = "/tmp/beacon-discord-XXXXXX";
    if (mkdtemp(folder) == nullptr)
    {
        fprintf(stderr, "no folder for the test: %s\n", strerror(errno));
        return 1;
    }
    test_webhook(folder);
    test_post_text();
    test_answers();
    test_state();
    test_posting(folder);
    for (const char* name : {"webhook", "curl", "answer", "request", "arguments", "environment", "state", "state.tmp"})
    {
        unlink((std::string(folder) + "/" + name).c_str());
    }
    rmdir(folder);
    if (g_failures != 0)
    {
        fprintf(stderr, "%u failures\n", g_failures);
        return 1;
    }
    printf("discord: all checks passed\n");
    return 0;
}
