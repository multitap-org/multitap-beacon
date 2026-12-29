// beacon_http: request parsing, join routes, the guest link derivations
// (vectors computed independently with Python's hashlib.blake2b), cards and
// the page.

#include "beacon_http.h"
#include "beacon_room_names.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static uint32_t g_failures = 0;

static void check(bool ok, const char* what)
{
    if (!ok)
    {
        fprintf(stderr, "FAIL: %s\n", what);
        g_failures++;
    }
}

static BeaconHttpParse parse(const std::string& text, BeaconHttpRequest* out)
{
    return beacon_http_parse_request(reinterpret_cast<const uint8_t*>(text.data()), text.size(), out);
}

static void test_requests()
{
    BeaconHttpRequest r;
    std::string get = "GET /join/7hqelxhbgx2e3 HTTP/1.1\r\nHost: beacon.get-piccolo.app\r\n"
                      "User-Agent: Discordbot\r\nX-Forwarded-For: 10.0.0.1, 203.0.113.9\r\n\r\n";
    check(parse(get, &r) == BeaconHttpParse::OK && r.method == BeaconHttpMethod::GET && r.head_size == get.size() &&
              strcmp(r.target, "/join/7hqelxhbgx2e3") == 0 && strcmp(r.host, "beacon.get-piccolo.app") == 0 &&
              !r.upgrade && r.has_forwarded && r.forwarded.ip[15] == 9,
          "a GET parses");
    for (size_t cut = 0; cut < get.size(); cut++)
    {
        if (parse(get.substr(0, cut), &r) != BeaconHttpParse::INCOMPLETE)
        {
            check(false, "every prefix of a valid GET is INCOMPLETE");
            break;
        }
    }
    check(parse("HEAD /join/7hqelxhbgx2e3/card.png HTTP/1.1\r\nHost: x\r\n\r\n", &r) == BeaconHttpParse::OK &&
              r.method == BeaconHttpMethod::HEAD,
          "a HEAD parses");
    std::string post = "POST /join/7hqelxhbgx2e3/card HTTP/1.1\r\nHost: x\r\nContent-Length: 1234\r\n\r\nbody";
    check(parse(post, &r) == BeaconHttpParse::OK && r.method == BeaconHttpMethod::POST && r.has_content_length &&
              r.content_length == 1234 && r.head_size == post.size() - 4,
          "a POST with Content-Length parses; the body isn't the head");
    check(parse("GET /signal HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\r\n", &r) == BeaconHttpParse::OK &&
              r.upgrade,
          "an Upgrade header is seen (the WebSocket parser takes it)");
    check(parse("GET / HTTP/1.1\r\nHost: <script>\r\n\r\n", &r) == BeaconHttpParse::OK && r.host[0] == '\0',
          "an odd Host is ignored, not repeated");

    const char* bad[] = {
        "PUT /join/7hqelxhbgx2e3 HTTP/1.1\r\n\r\n",
        "GET join HTTP/1.1\r\n\r\n",
        "GET /join/x HTTP/1.0\r\n\r\n",
        "GET /a b HTTP/1.1\r\n\r\n",
        "GET /a HTTP/1.1\r\nBad Header: x\r\n\r\n",
        "GET /a HTTP/1.1\r\n folded: x\r\n\r\n",
        "GET /a HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        "POST /a HTTP/1.1\r\nContent-Length: 12a\r\n\r\n",
        "POST /a HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
        "POST /a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        "GET /a HTTP/1.1\r\nContent-Length: 5\r\n\r\n",
        "GET /a HTTP/1.1\nHost: x\r\n\r\n",
        "GET /a\x01 HTTP/1.1\r\n\r\n",
    };
    for (uint32_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
    {
        if (parse(bad[i], &r) != BeaconHttpParse::INVALID)
        {
            fprintf(stderr, "  case %u\n", i);
            check(false, "a bad request is INVALID");
        }
    }
    std::string huge = "GET /a HTTP/1.1\r\nX: " + std::string(BEACON_HTTP_MAX_HEAD, 'a');
    check(parse(huge, &r) == BeaconHttpParse::INVALID, "a head past the limit is INVALID");
    std::string long_target = "GET /" + std::string(BEACON_HTTP_MAX_TARGET, 'a') + " HTTP/1.1\r\n\r\n";
    check(parse(long_target, &r) == BeaconHttpParse::INVALID, "a target past the limit is INVALID");
}

static void test_routes()
{
    BeaconJoinRoute route;
    check(beacon_http_join_route("/join/7hqelxhbgx2e3", &route) && route.kind == BeaconJoinKind::PAGE &&
              strcmp(route.room, "7hqelxhbgx2e3") == 0,
          "the page");
    check(beacon_http_join_route("/join/7hqelxhbgx2e3/", &route) && route.kind == BeaconJoinKind::PAGE,
          "the page with a slash");
    check(beacon_http_join_route("/join/7hqelxhbgx2e3?utm=x", &route) && route.kind == BeaconJoinKind::PAGE,
          "a query string is ignored");
    check(beacon_http_join_route("/join/7hqelxhbgx2e3/card.png", &route) && route.kind == BeaconJoinKind::CARD_PNG,
          "the card");
    check(beacon_http_join_route("/join/7hqelxhbgx2e3/card", &route) && route.kind == BeaconJoinKind::CARD_PUT,
          "the upload");
    check(beacon_http_join_route("/join/7hqelxhbgx2e3/seats", &route) && route.kind == BeaconJoinKind::SEATS_PUT,
          "the seats");
    check(beacon_http_join_route("/join/noise.png", &route) && route.kind == BeaconJoinKind::NOISE, "the white noise");
    // Typed from piccolo's capitals: either case, the room lowercased.
    check(beacon_http_join_route("/JOIN/7HQELXHBGX2E3", &route) && route.kind == BeaconJoinKind::PAGE &&
              strcmp(route.room, "7hqelxhbgx2e3") == 0,
          "an uppercase link: the page, its room lowercased");
    check(beacon_http_join_route("/Join/7hQeLxhbgx2e3/", &route) && strcmp(route.room, "7hqelxhbgx2e3") == 0,
          "mixed case too");
    const char* bad[] = {"/join/", "/join/7hqelxhbgx2e", "/JOIN/7HQELXHBGX2E", "/join/7hqelxhbgx2e1",
                         "/join/7hqelxhbgx2e3x", "/join/7hqelxhbgx2e3/card.jpg", "/join/7hqelxhbgx2e3/seat", "/status/", "/joinx/7hqelxhbgx2e3",
                         "/join/7hqelxhbgx2e3/../x"};
    for (uint32_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
    {
        check(!beacon_http_join_route(bad[i], &route), "not a join route");
    }
}

static void test_netplay_routes()
{
    BeaconNetplayRoute route = BeaconNetplayRoute::ROOMS;
    check(beacon_http_netplay_route("/netplay/", &route) && route == BeaconNetplayRoute::PAGE, "the rooms' page");
    check(beacon_http_netplay_route("/netplay?a=1", &route) && route == BeaconNetplayRoute::PAGE,
          "without its slash, with a query");
    check(beacon_http_netplay_route("/netplay/rooms?x", &route) && route == BeaconNetplayRoute::ROOMS, "the list");
    const char* bad[] = {"/", "/netpla", "/netplayx", "/netplay/x", "/netplay/rooms/", "/netplay/room", "/netplay//",
                         "/status/", "/join/netplay"};
    for (const char* target : bad)
    {
        check(!beacon_http_netplay_route(target, &route), "not a netplay route");
    }
    size_t size = 0;
    const char* page = reinterpret_cast<const char*>(beacon_netplay_page(&size));
    std::string text(page, size);
    check(text.find("<h1>Public netplay rooms</h1>") != std::string::npos &&
              text.find("</html>") != std::string::npos && text.find("innerHTML") == std::string::npos,
          "the rooms' page is whole, and never writes HTML from a title");
}

static void hex_to_bytes(const char* hex, uint8_t* out, size_t size)
{
    for (size_t i = 0; i < size; i++)
    {
        unsigned value = 0;
        sscanf(hex + i * 2, "%2x", &value);
        out[i] = static_cast<uint8_t>(value);
    }
}

static void test_derivations()
{
    // token "abcdefghijklmnopqrstuvwxyz": card key from net_guest (host side),
    // then room and meeting here.
    uint8_t card_key[32];
    hex_to_bytes("08df115380262124acd5de50e376071f05ef0e65857d278af6e0f52d01b4e1c2", card_key, 32);
    char room[BEACON_GUEST_ROOM_SIZE + 1];
    beacon_guest_room_from_card_key(card_key, room);
    check(strcmp(room, "7hqelxhbgx2e3") == 0, "the room from the card key (vector)");
    BeaconId meeting;
    beacon_guest_meeting_id(room, &meeting);
    uint8_t expected[16];
    hex_to_bytes("cef90bb0d95aa2ae4643af9cab828945", expected, 16);
    check(memcmp(meeting.bytes, expected, 16) == 0, "the meeting id from the room (vector)");
    for (uint32_t i = 0; i < 32; i++)
    {
        card_key[i] = static_cast<uint8_t>(i);
    }
    beacon_guest_room_from_card_key(card_key, room);
    check(strcmp(room, "4ecvcngq5gk2z") == 0, "the room from key 0..31 (vector)");
}

static void test_public_link()
{
    // Owner key 0..31.
    uint8_t owner_key[BEACON_OWNER_KEY_SIZE];
    for (uint32_t i = 0; i < sizeof(owner_key); i++)
    {
        owner_key[i] = static_cast<uint8_t>(i);
    }
    BeaconPublicLink link;
    beacon_public_link_from_owner_key(owner_key, &link);
    uint8_t meeting[16];
    hex_to_bytes("9b307e22c7c454c6cb0979d377152aeb", meeting, 16);
    check(strcmp(link.token, "ahi72vccru7tqnl2245as7u6h2") == 0 && strcmp(link.room, "sofljfzk2jd3q") == 0 &&
              memcmp(link.meeting.bytes, meeting, 16) == 0,
          "the public link from the owner key (vector)");
}

static void test_room_names()
{
    std::vector<std::string> names;
    char name[BEACON_ROOM_MAX_NAME + 1];
    bool shaped = true;
    for (uint32_t i = 0; i < beacon_room_name_count(); i++)
    {
        beacon_room_name(i, name);
        const char* space = strchr(name, ' ');
        shaped = shaped && space != nullptr && space[1] == name[0] && strlen(name) < BEACON_ROOM_MAX_NAME &&
                 beacon_room_text_allowed(name);
        for (const std::string& other : names)
        {
            shaped = shaped && other != name;
        }
        names.push_back(name);
    }
    check(shaped && names.size() >= 500, "the names: two words, one initial, no two alike");
    beacon_room_name(beacon_room_name_count(), name);
    check(names[0] == name, "a number past the end goes round");
    BeaconId meeting;
    meeting.bytes[0] = 0xff;
    meeting.bytes[2] = 0xff;
    check(beacon_room_name_first(&meeting) == 0xff00ffu % beacon_room_name_count(), "where a room starts");
}

// A minimal PNG head: signature + IHDR (the rest isn't read).
static std::string png(uint32_t width, uint32_t height, size_t extra)
{
    uint8_t head[33] = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 13, 'I', 'H', 'D', 'R'};
    for (uint32_t i = 0; i < 4; i++)
    {
        head[16 + i] = static_cast<uint8_t>(width >> (24 - 8 * i));
        head[20 + i] = static_cast<uint8_t>(height >> (24 - 8 * i));
    }
    head[24] = 8;
    head[25] = 2;
    return std::string(reinterpret_cast<const char*>(head), sizeof(head)) + std::string(extra, 'p');
}

static std::string upload(const std::string& title, const std::string& image)
{
    std::string body(32, '\x07');
    body += static_cast<char>(title.size());
    body += title;
    body += image;
    return body;
}

static bool parse_upload(const std::string& body, BeaconCardUpload* out)
{
    return beacon_card_parse_upload(reinterpret_cast<const uint8_t*>(body.data()), body.size(), out);
}

static void test_cards()
{
    BeaconCardUpload u;
    std::string title = "Teenage Mutant Ninja Turtles IV";
    std::string image = png(768, 672, 1000);
    check(parse_upload(upload(title, image), &u) && strcmp(u.title, title.c_str()) == 0 && u.width == 768 &&
              u.height == 672 && u.png_size == image.size() && u.card_key[0] == 7,
          "an upload parses");
    check(parse_upload(upload("ゼルダの伝説 夢をみる島", image), &u), "a UTF-8 title");
    check(parse_upload(upload(std::string(BEACON_CARD_MAX_TITLE, 'a'), png(1280, 960, 0)), &u),
          "the largest title and picture");
    check(parse_upload(upload("a", png(16, 16, BEACON_CARD_MAX_PNG - 33)), &u), "the largest PNG");
    check(!parse_upload(upload("a", png(16, 16, BEACON_CARD_MAX_PNG - 32)), &u), "a PNG over the limit");
    check(!parse_upload(upload("", image), &u), "an empty title");
    check(parse_upload(upload("Zelda", ""), &u) && u.png == nullptr && u.png_size == 0 && std::strcmp(u.title, "Zelda") == 0,
          "only a title (no screenshot)");
    check(!parse_upload(upload(std::string(BEACON_CARD_MAX_TITLE + 1, 'a'), image), &u), "a title over the limit");
    check(!parse_upload(upload("a\nb", image), &u), "a control character in the title");
    check(!parse_upload(upload("a\xc2\x85", image), &u), "a C1 control in the title");
    check(!parse_upload(upload("\xc0\xaf", image), &u), "an overlong in the title");
    check(!parse_upload(upload("\xed\xa0\x80", image), &u), "a surrogate in the title");
    check(!parse_upload(upload("ab\xe3\x81", image), &u), "a cut sequence at the title's end");
    check(!parse_upload(upload("a", png(1281, 10, 0)), &u), "too wide");
    check(!parse_upload(upload("a", png(10, 961, 0)), &u), "too tall");
    check(!parse_upload(upload("a", png(0, 10, 0)), &u), "zero wide");
    check(!parse_upload(upload("a", "GIF89a" + std::string(40, 'x')), &u), "not a PNG");
    check(!parse_upload(upload("a", png(10, 10, 0).substr(0, 30)), &u), "a PNG cut short");
    std::string short_title = upload("abc", image);
    short_title[32] = static_cast<char>(200);
    check(!parse_upload(short_title.substr(0, 40), &u), "a title running past the body");
}

static bool parse_seats(uint8_t players_in, uint8_t player_seats, uint8_t spectators_in, uint8_t spectator_seats,
                        BeaconSeatsUpload* out)
{
    uint8_t body[BEACON_SEATS_UPLOAD_SIZE];
    memset(body, 7, BEACON_GUEST_CARD_KEY_SIZE);
    body[32] = players_in;
    body[33] = player_seats;
    body[34] = spectators_in;
    body[35] = spectator_seats;
    return beacon_seats_parse_upload(body, sizeof(body), out);
}

static void test_seats()
{
    BeaconSeatsUpload u;
    check(parse_seats(1, 2, 0, 3, &u) && u.card_key[31] == 7 && u.seats.players_in == 1 && u.seats.player_seats == 2 &&
              u.seats.spectators_in == 0 && u.seats.spectator_seats == 3,
          "seats parse");
    check(parse_seats(16, 16, 16, 16, &u), "the most seats");
    check(parse_seats(0, 0, 0, 1, &u) && parse_seats(0, 1, 0, 0, &u), "one kind of seat only");
    check(!parse_seats(0, 17, 0, 0, &u) && !parse_seats(0, 0, 0, 17, &u), "over 16 seats");
    check(!parse_seats(3, 2, 0, 3, &u) && !parse_seats(0, 2, 4, 3, &u), "more in than seats");
    check(!parse_seats(0, 0, 0, 0, &u), "no seat at all");
    uint8_t body[BEACON_SEATS_UPLOAD_SIZE + 1] = {};
    body[33] = 2;
    check(!beacon_seats_parse_upload(body, BEACON_SEATS_UPLOAD_SIZE - 1, &u) &&
              !beacon_seats_parse_upload(body, BEACON_SEATS_UPLOAD_SIZE + 1, &u) &&
              beacon_seats_parse_upload(body, BEACON_SEATS_UPLOAD_SIZE, &u),
          "exactly 36 bytes");

    char line[64];
    BeaconSeats seats;
    seats.players_in = 1;
    seats.player_seats = 2;
    seats.spectators_in = 0;
    seats.spectator_seats = 3;
    check(beacon_seats_line(&seats, line, sizeof(line)) > 0 &&
              strcmp(line, "PLAYERS 1 OF 2 \xc2\xb7 SPECTATORS 0 OF 3") == 0 && !beacon_seats_full(&seats),
          "both kinds");
    seats.spectator_seats = 0;
    check(beacon_seats_line(&seats, line, sizeof(line)) > 0 && strcmp(line, "PLAYERS 1 OF 2") == 0,
          "no spectator seats: players only");
    seats.player_seats = 0;
    seats.players_in = 0;
    seats.spectators_in = 2;
    seats.spectator_seats = 4;
    check(beacon_seats_line(&seats, line, sizeof(line)) > 0 && strcmp(line, "SPECTATORS 2 OF 4") == 0,
          "no player seats: spectators only");
    seats.spectators_in = 4;
    check(beacon_seats_full(&seats) && beacon_seats_line(&seats, line, sizeof(line)) > 0 &&
              strcmp(line, "SPECTATORS 4 OF 4 \xc2\xb7 FULL") == 0,
          "every seat taken: the counts, then FULL");
    seats.players_in = 2;
    seats.player_seats = 2;
    seats.spectators_in = 3;
    seats.spectator_seats = 3;
    check(beacon_seats_line(&seats, line, sizeof(line)) > 0 &&
              strcmp(line, "PLAYERS 2 OF 2 \xc2\xb7 SPECTATORS 3 OF 3 \xc2\xb7 FULL") == 0,
          "both kinds full");
    seats.spectators_in = 0;
    seats.spectator_seats = 0;
    check(beacon_seats_line(&seats, line, sizeof(line)) > 0 && strcmp(line, "PLAYERS 2 OF 2 \xc2\xb7 FULL") == 0,
          "players full, no spectator seats: full");
    check(beacon_seats_line(&seats, line, 4) == 0, "a line that doesn't fit");
}

static void test_page()
{
    char out[64];
    check(beacon_html_escape("a<b>&\"c'", out, sizeof(out)) == 27 &&
              strcmp(out, "a&lt;b&gt;&amp;&quot;c&#39;") == 0,
          "escaping");
    check(beacon_html_escape("aaaaaaaaaaaa&", out, 14) == 0, "an escape that doesn't fit");

    std::vector<char> page(48 * 1024);
    BeaconJoinPage shown;
    shown.title = "<Zelda> & \"Link\"";
    shown.description = "desc";
    shown.image_url = "https://b.example/join/7hqelxhbgx2e3/card.png";
    shown.image_width = 768;
    shown.image_height = 672;
    size_t size = beacon_join_page_render(beacon_join_page_builtin(), &shown, page.data(), page.size());
    std::string text(page.data(), size);
    check(size > 0, "the built-in page renders");
    check(text.find("{{") == std::string::npos, "no placeholder is left");
    check(text.find("<Zelda>") == std::string::npos && text.find("&lt;Zelda&gt; &amp; &quot;Link&quot;") != std::string::npos,
          "the title is escaped");
    check(text.find("<meta property=\"og:image\" content=\"https://b.example/join/7hqelxhbgx2e3/card.png\">") !=
              std::string::npos,
          "og:image");
    check(text.find("<meta property=\"og:image:width\" content=\"768\">") != std::string::npos &&
              text.find("<meta property=\"og:image:height\" content=\"672\">") != std::string::npos,
          "og:image's size (WhatsApp)");
    // No og:url: the server never sees the link's #key, and Discord links the
    // card's title to og:url, so the card's link would lose the key.
    check(text.find("og:url") == std::string::npos, "no og:url (it would drop the #key)");
    size_t noise_size = 0;
    const uint8_t* noise = beacon_join_noise(&noise_size);
    uint32_t noise_width = 0;
    uint32_t noise_height = 0;
    check(beacon_png_size(noise, noise_size, &noise_width, &noise_height) && noise_width == BEACON_NOISE_WIDTH &&
              noise_height == BEACON_NOISE_HEIGHT,
          "the white noise PNG is compiled in, at its stated size");
    check(text.find("data-state=\"live\"") != std::string::npos &&
              text.find("<p class=\"seats\" id=\"seats\"></p>") != std::string::npos,
          "no seats known: an empty line (hidden by CSS), live");

    shown.seats = "PLAYERS 1 OF 2 \xc2\xb7 SPECTATORS 0 OF 3";
    size = beacon_join_page_render(beacon_join_page_builtin(), &shown, page.data(), page.size());
    text = std::string(page.data(), size);
    check(text.find("<p class=\"seats\" id=\"seats\">PLAYERS 1 OF 2 \xc2\xb7 SPECTATORS 0 OF 3</p>") !=
              std::string::npos,
          "the seats line");
    shown.seats = "PLAYERS 2 OF 2 \xc2\xb7 FULL";
    shown.full = true;
    size = beacon_join_page_render(beacon_join_page_builtin(), &shown, page.data(), page.size());
    text = std::string(page.data(), size);
    check(text.find("data-state=\"full\"") != std::string::npos &&
              text.find(">PLAYERS 2 OF 2 \xc2\xb7 FULL</p>") != std::string::npos &&
              text.find("No free seat</button>") != std::string::npos &&
              text.find("This session is full right now. A seat opens when someone leaves") != std::string::npos,
          "full: state full (the script offers no joining), the sentence is in the page");
    shown.ended = true;
    size = beacon_join_page_render(beacon_join_page_builtin(), &shown, page.data(), page.size());
    text = std::string(page.data(), size);
    check(text.find("data-state=\"ended\"") != std::string::npos, "ended wins over full");
    shown.ended = false;
    shown.full = false;
    shown.seats = "";

    check(beacon_join_page_render(beacon_join_page_builtin(), &shown, page.data(), 100) == 0,
          "a page that doesn't fit");

    char head[512];
    size_t head_size = beacon_http_response_head(404, nullptr, nullptr, 0, head, sizeof(head));
    check(head_size > 0 && strncmp(head, "HTTP/1.1 404 Not Found\r\n", 24) == 0 &&
              strstr(head, "Content-Length: 0\r\n\r\n") != nullptr && strstr(head, "Connection: close") != nullptr,
          "a 404 head");
}

int main()
{
    test_requests();
    test_routes();
    test_netplay_routes();
    test_derivations();
    test_public_link();
    test_room_names();
    test_cards();
    test_seats();
    test_page();
    if (g_failures != 0)
    {
        fprintf(stderr, "%u failures\n", g_failures);
        return 1;
    }
    printf("http: all checks passed\n");
    return 0;
}
