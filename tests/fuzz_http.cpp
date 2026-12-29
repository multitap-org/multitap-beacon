// libFuzzer target for beacon_http: the request parser never reads past
// `size`, and an accepted request ends with its blank line and fits the
// limits; the join route and the card and seats upload parsers hold their
// rules on the same bytes.

#include "beacon_http.h"

#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    BeaconHttpRequest request;
    if (beacon_http_parse_request(data, size, &request) == BeaconHttpParse::OK)
    {
        if (request.head_size < 4 || request.head_size > size || request.head_size > BEACON_HTTP_MAX_HEAD ||
            memcmp(data + request.head_size - 4, "\r\n\r\n", 4) != 0 || request.target[0] != '/' ||
            strlen(request.target) > BEACON_HTTP_MAX_TARGET || strlen(request.host) > BEACON_HTTP_MAX_HOST ||
            (request.method == BeaconHttpMethod::GET && request.content_length != 0))
        {
            abort();
        }
        BeaconHttpRequest again;
        if (beacon_http_parse_request(data, request.head_size, &again) != BeaconHttpParse::OK ||
            strcmp(again.target, request.target) != 0)
        {
            abort();
        }
        BeaconJoinRoute route;
        bool joins = beacon_http_join_route(request.target, &route);
        BeaconNetplayRoute netplay;
        size_t room_size = route.kind == BeaconJoinKind::NOISE ? 0 : BEACON_GUEST_ROOM_SIZE;
        if ((joins && strlen(route.room) != room_size) ||
            (beacon_http_netplay_route(request.target, &netplay) &&
             (joins || strncmp(request.target, "/netplay", 8) != 0)))
        {
            abort();
        }
    }
    BeaconCardUpload upload;
    if (beacon_card_parse_upload(data, size, &upload))
    {
        bool picture_ok = upload.png == nullptr
                              ? upload.png_size == 0 && upload.width == 0 && upload.height == 0
                              : upload.png >= data && upload.png + upload.png_size == data + size &&
                                    upload.png_size <= BEACON_CARD_MAX_PNG && upload.width > 0 &&
                                    upload.width <= BEACON_CARD_MAX_WIDTH && upload.height > 0 &&
                                    upload.height <= BEACON_CARD_MAX_HEIGHT;
        if (!picture_ok || strlen(upload.title) == 0 || strlen(upload.title) > BEACON_CARD_MAX_TITLE)
        {
            abort();
        }
        char escaped[BEACON_CARD_MAX_TITLE * 6 + 1];
        if (beacon_html_escape(upload.title, escaped, sizeof(escaped)) == 0 || strchr(escaped, '<') != nullptr)
        {
            abort();
        }
    }
    BeaconSeatsUpload seats;
    if (beacon_seats_parse_upload(data, size, &seats))
    {
        const BeaconSeats* c = &seats.seats;
        char line[64];
        if (size != BEACON_SEATS_UPLOAD_SIZE || c->player_seats > BEACON_SEATS_MAX ||
            c->spectator_seats > BEACON_SEATS_MAX || c->players_in > c->player_seats ||
            c->spectators_in > c->spectator_seats || c->player_seats + c->spectator_seats == 0 ||
            beacon_seats_line(c, line, sizeof(line)) == 0)
        {
            abort();
        }
    }
    return 0;
}
