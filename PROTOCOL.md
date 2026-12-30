# Beacon protocol v1

Draft by the netcode session (2026-11-20), fixed and frozen by the beacon session the same
day. The canonical copy is `PROTOCOL.md` in the beacon repo (multitap-org/multitap-beacon, local
`.repos/beacon`); this file is kept identical. The wire code is `wire/beacon_wire.h/.cpp`
there: frontends-common should use that library (submodule), not re-implement the layout.

Goal: two piccolo-family programs that are ALREADY paired (piccolo host + piccoletto client)
find each other across the internet. The server reflects public addresses (STUN-like) and
introduces peers; both sides then punch through NAT on their own ENet socket. NO relay, ever:
if punching fails, the client says "couldn't connect". Decisions (Andrés): free software, MIT,
easy to self-host, server configurable in piccolo with one default; C++.
Later (phase 2): a signed central directory of servers. The protocol must never let anyone
make the server (or a peer) run anything: fixed-size binary messages only, no strings, no
lengths taken from the wire.

## Transport

- UDP only. Server listens on two ports: PRIMARY (default 55430) and SECONDARY (55431, for
  NAT-type detection). IPv6 and IPv4 on one dual-stack socket each (IPv4-mapped).
- PRIMARY answers BIND, REGISTER and MEET. SECONDARY answers BIND only (anything else there is
  dropped). Both also answer STUN Binding Requests (see STUN).
- Every message starts with an 8-byte header:
  `magic "MTBC"` (4) | `version 1` (1) | `type` (1) | `reserved 0` (2).
- Each type has ONE exact total size (table below). A packet is dropped silently when its size
  isn't exactly that, or the magic, version or type is wrong, or the reserved bytes, the zero
  padding or any field rule below doesn't hold. Nothing is ever read as a length.
- Integers little-endian (ports and ttl included). The nonce is 8 opaque bytes (the code holds
  it as a uint64_t written little-endian, so any byte order round-trips).
- Address (20 bytes): 16-byte IPv6 in network order (IPv4 as `::ffff:a.b.c.d`) | port (2, LE)
  | 2 bytes zero. Port 0 is invalid.
- Meeting id (16 bytes): all zero is invalid.
- Anti-amplification: every reply to the sender is the same size or smaller than the request
  (requests are padded with zeros to their reply's size), with ONE exception, STUN (below). The
  server sends to a third address only in one case: the INTRO to a host that registered with a
  valid cookie (so it proved it receives at that address), at most 4 per second per
  registration.
- STUN shares the sockets: a packet whose first byte has its two top bits zero (0x00-0x3F,
  RFC 7983) is STUN; "MTBC" starts with 0x4D. See "STUN" below.

## Messages

Offsets count from the start of the packet (the header is bytes 0-7).

| type | name | dir | total | body |
|---|---|---|---|---|
| 1 | BIND | c->s | 36 | 8 nonce, 16 zero (20) |
| 2 | BOUND | s->c | 36 | 8 nonce, 16 observed address (20) |
| 3 | REGISTER | host->s | 164 | 8 nonce, 16 cookie (16, zero = none), 32 count 1-8, 33 zero (3), 36 ids[8] (16 each) |
| 4 | COOKIE | s->host | 32 | 8 nonce, 16 cookie (16) |
| 5 | REGISTERED | s->host | 36 | 8 nonce, 16 fresh cookie (16), 32 accepted 0-8, 33 zero (1), 34 ttl seconds (2) |
| 6 | MEET | c->s | 52 | 8 nonce, 16 meeting id (16), 32 zero (20) |
| 7 | INTRO | s->both | 52 | 8 nonce (the MEET's), 16 meeting id (16), 32 the other side's address (20) |
| 8 | NOT_FOUND | s->c | 32 | 8 nonce, 16 meeting id (16) |
| 9 | PUNCH | peer<->peer | 32 | 8 nonce (the MEET's), 16 meeting id (16) |
| 10 | PRESENCE | c->s | 148 | 8 nonce, 16 count 1-8, 17 zero (3), 20 ids[8] (16 each) |
| 11 | PRESENT | s->c | 20 | 8 nonce (the PRESENCE's), 16 bits (bit i = ids[i] is registered), 17 zero (3) |

Field rules: REGISTER's and PRESENCE's ids `[0, count)` are non-zero and the ids from `count` on are all zero;
REGISTERED's accepted is 0-8; every address has a non-zero port and zero padding.

- **Meeting id** (computed by the peers, opaque to the server): first 16 bytes of
  BLAKE2b("multitap beacon v2" || X25519(own static, other's static) || host's static public
  key). Both sides of a pairing compute the same id for each direction; the server can't link
  it to keys or devices. (An all-zero result is astronomically unlikely; if it happens, that
  pairing just can't use beacon.) The host's key is in it since 2026-12-04 (v2): two piccolos
  paired with each other are each the other's host, and with one id for both (v1) both
  registered it, so a MEET could find the asker's own entry (the same family is preferred)
  and introduce a device to itself.
- **PRESENCE** (2026-11-22): a client asks which of up to 8 meeting ids are registered now (either
  family), to show its paired hosts ONLINE / OFFLINE without starting a meeting. Nothing is
  stored and nobody is told; PRESENT is smaller than PRESENCE. Primary socket only, under the same
  per-source rate limit as REGISTER and MEET. Anyone who knows a meeting id can ask, and ids are
  secret.
- **REGISTER** comes from the host's ENet socket (so the stored address is that socket's NAT
  mapping): one per 8 paired devices, every 20 s (this also keeps the mapping alive).
  - Cookie zero or not valid: the server answers COOKIE only and stores nothing. The host
    resends the REGISTER at once with that cookie.
  - Cookie valid: the server stores, per id, (address, expiry = now + 60 s) and answers
    REGISTERED with how many ids it accepted, the ttl (60) and a FRESH cookie: the host uses
    that one in its next REGISTER, so in steady state there's no extra round trip.
  - Cookie = first 16 bytes of keyed BLAKE2b(key = server secret of epoch E,
    message = address ip (16) | port LE (2) | E as u64 LE (8)). An epoch is 60 s; each epoch
    gets a new random 32-byte secret and the server keeps the previous one, so a cookie is
    valid for 60-120 s. Server restart = new secrets: hosts just get a COOKIE and go on.
  - The server keeps one entry per id AND address family (IPv4 / IPv6). A host whose server has
    both A and AAAA records should register over both (same ENet socket, dual-stack), so a
    client on either family finds it. Re-registering an id from a new address moves the entry
    (NAT rebinding); Noise XX authenticates later, so a hijack can only deny service, and ids
    are secret.
  - Limits: ids per source (default 128; source = the IPv4 address, or the IPv6 /64), total
    entries (default 65536). Ids over a limit aren't stored (accepted < count tells the host).
- **MEET** comes from the client's ENet socket too (that's the address the host will punch).
  Registered: INTRO to the client (host's address) and INTRO to the host (client's address),
  both with the MEET's nonce, same family entry preferred. Not registered: NOT_FOUND. A second
  MEET for the same entry within 250 ms is dropped (the client retries every 500 ms if it got
  nothing).
- **BIND** to PRIMARY and SECONDARY from the same socket: different observed ports =
  endpoint-dependent mapping (symmetric NAT: punching will likely fail; the client can say so
  early).
- **Rate limits** per source (IPv4 address or IPv6 /64): token bucket, default 20 packets/s,
  burst 60, every message type counts. Sources that don't fit in the source table (full of
  recently active sources) share one overflow bucket (default 1000 packets/s). Over the limit:
  dropped silently.
- After INTRO both peers send PUNCH every 100 ms for up to 5 s to the given address while the
  client also starts the ENet connect; first ENet connection wins (then Noise XX as on the LAN,
  which authenticates; PUNCH carries nothing secret). No answer in 5 s: "couldn't connect".
  PUNCH, like the server's replies, arrives on the ENet socket: the intercept callback picks out
  packets that decode as beacon messages (exact size + magic), everything else goes to ENet.
- The host accepts INTRO only from the configured server's address and only for ids it
  registered; the client accepts INTRO / NOT_FOUND only for its pending MEET's nonce and id.

## STUN

beacon is also a plain STUN server for browsers (WebRTC's `iceServers:
[{urls: "stun:<beacon>:55430"}]`): it answers RFC 5389 / 8489 Binding Requests on PRIMARY,
SECONDARY and, if the operator opens it, a STUN-only port (`--stun-port`, usually 3478, off by
default; that socket answers STUN and nothing else).

- Accepted: exactly type 0x0001 (Binding Request) with the magic cookie 0x2112A442; size 20-548
  bytes, a multiple of 4, equal to 20 + the length field; the attributes (4-byte header, value
  padded to 4) fill the body exactly. Their contents are never read (no MESSAGE-INTEGRITY, no
  FINGERPRINT check: public STUN). Anything else is dropped silently: indications, responses,
  other methods, RFC 3489 requests without the cookie. No error responses are ever sent.
- Response: Binding Success (0x0101), same transaction id, one attribute: XOR-MAPPED-ADDRESS
  with the address beacon would report in BOUND (`--public-address` applies). 32 bytes for an
  IPv4 sender (an IPv4-mapped address is answered as family 0x01), 44 for IPv6.
- Same per-source rate limit as every other message.
- **The amplification exception:** browsers send header-only requests (20 bytes) and beacon
  can't make them pad, so a response is 1.6x the request for IPv4 (32 / 20) and 2.2x for IPv6
  (44 / 20). That's what every public STUN server does; the per-source token bucket and the
  overflow bucket cap what any one spoofed address can receive.

## Signaling (WebRTC)

For browsers, which can't send raw UDP: a WebSocket listener carries the WebRTC offer, answer
and ICE candidates between two peers that know the same meeting id. beacon passes them along
without reading them; the peers then connect directly (ICE, with beacon as their STUN server).
There is no relay here either: if ICE fails, the client says "couldn't connect".

### Transport

- WebSocket (RFC 6455) on TCP 55432, bound to 127.0.0.1 by default. beacon never does TLS: a
  proxy (Caddy, Nginx Proxy Manager) serves it as `wss://<beacon>/signal` (any path). Browsers on
  an https page refuse plain ws://, so the proxy is required for any browser use.
- The client opens it with the subprotocol `multitap-beacon.1`
  (`new WebSocket(url, "multitap-beacon.1")`); a handshake without it gets HTTP 400.
- Strict subset: binary messages only, one frame each (no fragmentation), masked, no
  extensions (permessage-deflate is declined), lengths up to 4120 bytes in the 7-bit or 16-bit
  form. Text, continuation, a 64-bit length or a broken rule close the socket (1003, 1002 or
  1009). Ping gets pong; close is echoed.
- Timeouts: 5 s to finish the handshake; a socket that sends no frame for 60 s is closed (1001).
  A host re-sends its JOINs every 20 s, which also keeps the socket open.

### Messages

One binary WebSocket message = one message, with the same 8-byte header as UDP (`"MTBC"`,
version 1, type, two zero bytes) and types from 16 up (they never decode as UDP messages, nor
the reverse). Room = a meeting id (16 bytes, never zero). Every type has one fixed size except
SIGNAL, GUEST_SIGNAL and PING_SIGNAL, whose blob size is what the WebSocket message has left (never a
field).

| type | name | dir | total | body |
|---|---|---|---|---|
| 16 | JOIN | c->s | 28 | 8 room (16), 24 role (1 = host, 2 = client), 25 zero (3) |
| 17 | JOINED | s->c | 28 | 8 room (16), 24 other side present (0 / 1), 25 zero (3) |
| 18 | LEAVE | c->s | 24 | 8 room (16) |
| 19 | PEER_JOINED | s->c | 24 | 8 room (16) |
| 20 | LEFT | s->c | 24 | 8 room (16) |
| 21 | SIGNAL | both | 25-4120 | 8 room (16), 24 blob (1-4096 bytes) |
| 22 | NOT_FOUND | s->c | 24 | 8 room (16) |
| 23 | REFUSED | s->c | 28 | 8 room (16), 24 reason (1 = too many rooms on this socket, 2 = room table full, 3 = guests full, 4 = wrong room kind, 5 = too often, 6 = public list full, 7 = too many public rooms from this source, 8 = a text isn't allowed), 25 zero (3) |
| 24 | GUEST_JOINED | s->c | 28 | 8 room (16), 24 guest (0-7), 25 zero (3) |
| 25 | GUEST_LEFT | s->c | 28 | 8 room (16), 24 guest (0-7), 25 zero (3) |
| 26 | GUEST_SIGNAL | both | 29-4120 | 8 room (16), 24 guest (0-7), 25 zero (3), 28 blob (1-4092 bytes) |
| 27 | PUBLISH | c->s | 560 | 8 room (16), 24 owner key (32), 56 room info (504) |
| 28 | PUBLISHED | s->c | 56 | 8 room (16), 24 name (32) |
| 29 | PING_SIGNAL | both | 29-4120 | 8 room (16), 24 ping place (0-3), 25 zero (3), 28 blob (1-4092 bytes) |

JOIN's role is 1 = host, 2 = client, 3 = guest room host, 4 = guest (guest rooms below), 5 = ping
(public rooms below).

- A room holds one host socket and one client socket. **JOIN** puts the socket on its role's
  side and answers JOINED (with whether the other side is there); the other side, if present,
  gets PEER_JOINED. JOIN again from the same socket refreshes it (the host's keepalive). JOIN
  for a side another socket holds **replaces** it (a reconnect before the old socket timed
  out): the old socket gets LEFT and leaves the room, and the other side gets PEER_JOINED again
  (start over). One socket can't hold both sides of a room (closed, 1008).
- **SIGNAL** from a socket in the room goes to the other side byte for byte (the whole message,
  header included). With no one on the other side, or from a socket not in the room:
  NOT_FOUND (the client maps it to "host offline", as on UDP).
- **LEAVE**, or the socket closing, takes it out of its rooms; the other side gets LEFT. A room
  with nobody left is forgotten.
- Over a limit, JOIN gets REFUSED (nothing changes). Any other client message that doesn't
  decode, or a server-only type, closes the socket (1002).
- **Blobs are end-to-end encrypted by the peers** (beacon never sees SDP or candidates, so
  never the peers' IPs from them): `crypto_aead_lock` (XChaCha20-Poly1305), a random 24-byte
  nonce per blob, the direction (host to client / client to host) in the associated data, key
  = BLAKE2b("multitap signal v1" || X25519(own, other)). 40 bytes of overhead; a data-channel
  SDP is 0.5-1 KiB, so 4096 is plenty. Tampering only breaks the connection; Noise XX
  authenticates afterwards anyway. (The pairing room, which has no shared key yet, is the one
  plain-text case: see the netcode notes.)

### Guest rooms (guest links)

A piccolo streaming to friends who open a link (piccolo's REMOTE PLAY TOGETHER) meets several
guests in one room:

- **JOIN role 3** (guest room host) makes the room, or refreshes it (the host's 20 s keepalive).
  A second host socket replaces the first: the old one gets LEFT, and so does every guest (they
  start over).
- **JOIN role 4** (guest) only enters a guest room whose host is there (else NOT_FOUND; a guest
  never makes a room). The guest gets the first free index (0-7): JOINED (other side present)
  to the guest, GUEST_JOINED with the index to the host. With 8 guests: REFUSED 3. Guest JOINs
  that aren't refreshes cost a token: 10 a minute per socket, burst 5 (REFUSED 5).
- A guest's **SIGNAL** reaches the host as **GUEST_SIGNAL** with the guest's index; the host's
  GUEST_SIGNAL reaches that guest as SIGNAL. A guest's blob is at most 4092 bytes (it must fit
  with the index): a larger one closes the guest's socket (1009). A GUEST_SIGNAL to an index
  nobody holds gets the host a GUEST_LEFT. The host's GUEST_SIGNALs have a rate of their own, the
  same as its PING_SIGNALs ("Ping" below), and are dropped over it. The host's plain SIGNAL in a guest room gets
  NOT_FOUND.
- A guest leaving (LEAVE or its socket closing): GUEST_LEFT to the host. The host leaving ends
  the room: every guest gets LEFT.
- Roles 1 / 2 on a guest room, and 3 / 4 on a plain room: REFUSED 4.
- Guests use the same blob sealing as everyone, with a key from the link's token (below), which
  beacon never sees.

### Guest links: the join page and its card

Besides WebSocket, the same listener answers a few plain HTTP/1.1 requests (no Upgrade header):

| request | answer |
|---|---|
| GET or HEAD `/join/<room>` | the join page (HTML): opens piccoletto, with og:title / og:image for chat apps |
| GET or HEAD `/join/<room>/card.png` | the card's PNG, or 404 |
| POST `/join/<room>/card` | 204, or 400 / 403 / 404 / 413 / 429 / 503 |
| POST `/join/<room>/seats` | 204, or 400 / 403 / 404 / 429 / 503 |
| GET or HEAD `/netplay/` | the page of the public rooms (HTML; "Public rooms" below) |
| GET or HEAD `/netplay/rooms` | the list of public rooms (binary), or 503 |

- A link is `https://<beacon>/join/<room>#<token>`. The token (26 base32 characters, 130 bits)
  is after the `#`: browsers never send it, so beacon never sees it. From it (BLAKE2b, `||` is
  concatenation, the prefixes are their ASCII bytes):
  - card key = BLAKE2b-256("multitap guest card v1" || token), the host's proof for the card;
  - room = the first 13 lowercase base32 characters (RFC 4648 alphabet, 65 bits) of
    BLAKE2b-256("multitap guest room v1" || card key): the link's `<room>`;
  - meeting id = BLAKE2b-128("multitap guest v1" || room): the guest room (signaling) and the
    UDP meeting id;
  - signaling key = BLAKE2b-256("multitap guest signal v1" || token): the blobs' sealing key.
  So beacon can check a card upload against the room without the token, and nobody can put a
  card on someone else's room.
- The upload's body (Content-Length, at most 256 KiB + 97): card key (32), title length (1),
  title (1-64 bytes of UTF-8, no control characters), then a PNG (at most 256 KiB, 1280 x 960:
  its signature and IHDR are checked, nothing else is read). Accepted only while the room's
  host is in its guest room (404 otherwise, checked before the body is read and again after);
  a card key that doesn't hash to the room: 403. One card per room; replacing it 4 times a
  minute at most (429).
- The seats upload says how many are in the session, numbers only (never names). Its body is
  exactly 36 bytes (Content-Length 36, else 400): card key (32), players in (1), player seats
  (1), spectators in (1), spectator seats (1). Each seat count is 0-16, no more in than seats
  for either kind, at least one seat in all (else 400). The card key is checked like the
  card's (403), and the room's host must be in its guest room (404, checked before the body
  and again after). 30 a minute per room, burst 10 (429): the host sends on every join and
  leave, and every 20 s. The seats are kept with the room's card, or alone when the card
  hasn't come (or never comes); a card upload keeps the seats and a seats upload keeps the
  card. They are forgotten with the card, 60 s after the guest room ends. An older host sends
  nothing, and a host ignores a 404 from an older beacon (no `/seats` route).
- The page shows the seats under its title: `PLAYERS 1 OF 2 · SPECTATORS 0 OF 3` (a kind with
  0 seats left out). With every seat taken (a kind with 0 seats counts as full) it adds
  ` · FULL`, and instead of the join buttons it shows a disabled "No free seat" and a sentence:
  its script offers no way to join. No line when no seats were sent, or once the room has
  ended. Seats alone don't change the page's title, image or og tags.
- The page is the same for everyone; its title and image are the card's (escaped), or a plain
  "A piccolo session" with the piccolo icon. Its script reads the token from the `#` and offers
  piccoletto: on Android an `intent://join/<room>?t=<token>` with piccoletto in the browser as
  the fallback; on a computer a plain `piccoletto://join/<room>?t=<token>` (the installed app's
  handler) beside piccoletto in the browser, the browser first; on iOS the browser only
  (`https://get-piccolo.app/play/piccoletto/#join=<room>.<token>`; `&b=<host>` is added for a
  beacon other than beacon.get-piccolo.app). The page sends nothing. For a netplay room it reads
  `https://get-piccolo.app/play/cores.json` (core id to folder): the browser is offered only for a core that
  Play has.
- Cards (with their seats) live in memory only (64 by default, `--max-cards`), and are deleted 60 s after their
  guest room ends (the grace covers a host's reconnect). A card being sent when it's replaced
  or deleted is cut off (the connection closes).
- Strict subset: one request per connection (`Connection: close`), heads up to 4 KiB, no
  chunked bodies, no body on GET. Uploads and pages take a slot from small pools (4 and 32 by
  default): with none free, 503 (a seats body is small and needs no upload slot). 20 s to send an upload's body, 30 s to read a response.

### Public rooms

A host can make a room public (Andrés, 2026-12-28): beacon lists it, on its page `/netplay/`, for piccolo
and piccoletto, and on the project's Discord. A public room is a guest room with a link of its own, apart
from the host's private link, whose token nobody but its guests ever sees. The public link's token is on the
list, so beacon and everybody else knows it. That is the one exception to "beacon never sees the token".

**The owner key.** Everything a guest link derives from its token (the card key too) is known to every
visitor of a public room, so none of it proves who the host is. A public link starts one step earlier:

- owner key: 32 random bytes the host makes for this room and gives to beacon only;
- token = the first 26 lowercase base32 characters of BLAKE2b-256("multitap public room v1" || owner key);
- card key, room, meeting id and signaling key: from the token, as for every guest link.

beacon derives the meeting id from the owner key again on every PUBLISH, so it keeps no owner on record,
and a host that comes back after a restart of beacon just publishes again.

**PUBLISH** opens the public room, lists it, and refreshes both. The host sends it instead of JOIN role 3:
every 20 s, and at once when what the room shows changes (somebody joins or leaves).

- The room must be the owner key's (else the socket is closed, 1008).
- The first one makes the guest room with this socket as its host, and lists it. Whatever another socket
  holds under that meeting id is ended first (everybody in it gets LEFT): only the owner key counts.
- beacon answers PUBLISHED with the room's **name**: two words with the same initial, such as "Lively Lynx",
  UTF-8 padded with zeros. beacon picks it from its own word lists, starting from the meeting id, and no two
  listed rooms share one. A host never sends a name, so nobody can put a device's name, or anything else,
  there.
- REFUSED changes nothing: 1 or 2 as for JOIN; 5 for more than 30 PUBLISHes a minute per socket (burst 10),
  or more than 10 rooms opened in 10 minutes by one source; 6 with 64 rooms listed (`--max-public-rooms`,
  64 at most); 7 with 4 rooms of one source listed (`--max-public-rooms-per-source`); 8 for a text that
  breaks the text rules below. A refused refresh leaves the room listed as it was.
- The room leaves the list, and its guests get LEFT, when the host sends LEAVE, when its socket closes (or
  is idle for 60 s), and 60 s after its last PUBLISH even if the socket lives on. Nothing about it is kept,
  except for its Discord message, which is deleted 60 s later unless the room comes back.
- Guests come in as in any guest room (JOIN role 4, SIGNAL / GUEST_SIGNAL, sealed blobs). The host asks its
  user before it seats one: beacon has no part in that.
- JOIN role 3 on a public room: REFUSED 4, from any socket. `/join/<room>/card` and `/join/<room>/seats`: 403
  while the room is public (its seats are in PUBLISH, and a public room has no screenshot: strangers'
  pictures aren't shown). Its join page shows the listed title and seats.

**Room info** (504 bytes; offsets from its start). Texts are padded with zeros and may fill their field.

| offset | field | size | |
|---|---|---|---|
| 0 | mode | 1 | 0 STREAM (guests join with piccoletto), 1 LINK (PASSTHROUGH in piccolo), 2 ROLLBACK, 3 LINK_CABLE (guests join with piccolo) |
| 1 | players in, player seats, spectators in, spectator seats | 4 | guests only, in every mode: the host is in none of them (LINK with 4 consoles has 3 player seats). The rules of the seats upload (each 0-16, no more in than seats, at least one seat) |
| 5 | zero | 3 | |
| 8 | title | 64 | the game's title, UTF-8, not empty |
| 72 | system | 32 | what the game runs on ("Nintendo DS"), UTF-8, may be empty |
| 104 | core name | 64 | library_name, UTF-8, not empty |
| 168 | core version | 64 | library_version, UTF-8, may be empty |
| 232 | core build | 64 | the build id, lowercase hex digits, empty = unknown |
| 296 | core id | 32 | the core's file name without `_libretro` (a-z, 0-9, `_`, `-`), may be empty; Play's `cores.json` has its folder |
| 328 | game id | 48 | which game exactly, printable ASCII (ROLLBACK and LINK_CABLE: CRC-32 and size, "crc32:89abcdef-1048576"; LINK also "serial:NTR-ADAE"). In LINK_CABLE it is the host's game: the guest may play another one. ROLLBACK and LINK_CABLE need one; LINK and STREAM may leave it empty |
| 376 | group | 32 | LINK and LINK_CABLE between different games: the compatibility group from the core's `netplay.cfg`, printable ASCII. A game belongs to one group at most; empty = the same game only |
| 408 | protocol | 32 | what both cores must agree on, printable ASCII; empty = the core version. LINK: netpacket's `protocol_version`; ROLLBACK: `rollback/<NET_ROLLBACK_VERSION>`; LINK_CABLE: `cable/<its version>` |
| 440 | host check | 32 | below; opaque to beacon |
| 472 | extra | 32 | zero for now. beacon passes it along unread, so a later piccolo can use it without a new beacon |

- **Text rules.** Broken UTF-8, a control character, a byte after the padding starts, or a value outside its
  field's alphabet isn't a PUBLISH at all (1002), and neither is ROLLBACK or LINK_CABLE without a game id. What well-formed text may not say gets REFUSED 8: characters
  nobody sees or that turn the text around (zero width, bidirectional controls, private use, blanks other than
  the space and the ideographic space),
  more than two combining marks in a row, a space at either end, `://`, `www.`, and a word with a dot
  followed by a slash (`example.com/x`). Pages and Discord show texts as plain text whatever they say.
- **Host check** = BLAKE2b-256("multitap public host v1" || meeting id || the host's static public key, the
  one it uses in Noise XX). Anyone with the token can answer as the host, so the token's proofs
  (`guest_welcome`) say nothing here. A guest compares this with the key it met in the handshake and hangs up
  if it isn't the host's. What's left is trusting beacon's list, and the hash doesn't let the same device be
  recognized from one room to the next. The meeting id over UDP isn't secret either: somebody else can
  REGISTER it, and then this check fails and the guest goes on to WebRTC.

**The list** is `GET /netplay/rooms`: the public rooms of the moment, one answer for everybody
(`application/octet-stream`, `Cache-Control: public, max-age=5`, `Access-Control-Allow-Origin: *`; ask every
10 s at most). Integers are little-endian.

- Head, 16 bytes: `"MTBR"` (4), version 1 (1), zero (1), record size (2), count (2), zero (6).
- Then `count` records of `record size` bytes, in no particular order, and nothing else:

| offset | field | size |
|---|---|---|
| 0 | room (13 base32 characters) | 13 |
| 13 | token (26 base32 characters) | 26 |
| 39 | zero | 1 |
| 40 | meeting id | 16 |
| 56 | name | 32 |
| 88 | open for this many seconds | 4 |
| 92 | zero | 4 |
| 96 | room info | 504 |

- The record size is 600 today. A later beacon may append fields: a reader takes any size from 600 to 2048
  that is a multiple of 4 and ignores what it doesn't know. It takes 256 records at most, and skips a record
  that breaks a rule (a new mode, say) without dropping the rest. At 64 rooms the answer is 38 KiB.
- The link of a listed room is the ordinary one, `https://<beacon>/join/<room>#<token>`, with
  `&m=link&c=<core id>` (LINK), `&m=rollback&c=<core id>` (ROLLBACK) or `&m=cable&c=<core id>` (LINK_CABLE)
  after it when it has a core id: the join page then offers piccolo, in the browser with that core or the
  installed app. LINK_CABLE is for the installed app only for now.

**Ping.** A list shows the real latency from the visitor's own device to each host, measured over a
throwaway WebRTC connection. The visitor and the host learn each other's address from it, as they would by
joining.

- The visitor JOINs with role 5. Only a public room takes it (else NOT_FOUND), it gets JOINED (other side
  present), and it takes no guest's place: a room has 4 ping places. All taken: REFUSED 3. More than 30 pings
  a minute in a room (burst 10), or 60 a minute from a socket (burst 16): REFUSED 5.
- Its SIGNALs (blobs up to 4092 bytes) reach the host as **PING_SIGNAL** with the place; the host's
  PING_SIGNAL reaches it as SIGNAL, or nobody if the place is empty. The host hears nothing else about it: an
  offer starts a ping, and a new offer on a place replaces the ping that was there.
- Blobs aren't sealed (everybody knows the token). They are the clients' usual ones: `d` | `offer` or
  `answer` | 0 | SDP, and `c` | mid | 0 | candidate.
- One data channel, negotiated, id 1, unordered, no retransmits. The visitor sends messages of 8 bytes and
  the host sends each back as it came, 5 at most, and nothing else: no Noise, no guest, no seat. The host
  closes it after the fifth or 10 s after the offer, and holds at most 4 at once. The visitor shows the
  median and closes.
- beacon takes a ping out of the room 10 s after its JOIN (LEFT).
- An offer costs the host about 11 messages (an answer and its candidates), and strangers decide how many offers
  come. So its PING_SIGNALs don't count for the socket's rate: they have their own (40 per second, burst 240;
  32 KiB per second, burst 128 KiB), and what goes over it is dropped. The socket stays open.
- The same goes for what a public room's guests and pings send its host. When the host isn't reading fast enough,
  it's dropped, and the host isn't closed as a slow reader for it.

**Discord.** With a webhook address, beacon posts each room 20 s after it opens and deletes the post when the
room is gone for 60 s. Without one nothing is posted. The address is the operator's secret: it is never
logged or shown.

### Limits

Per socket: 64 rooms; 20 messages per second (burst 60) and 16 KiB per second (burst 64 KiB);
over a rate, the socket closes (1008). A host's GUEST_SIGNALs and PING_SIGNALs each have their own
rate instead (40 per second, burst 240; 32 KiB per second, burst 128 KiB) and are dropped over it. Per source (IPv4 address or IPv6 /64): 8 sockets; more
get HTTP 429 at the handshake. 1024 sockets and 65536 rooms in total. All are options.

The source is the TCP peer, or, when the peer is a trusted proxy (`--trusted-proxy`; loopback
always), the last address of the handshake's last `X-Forwarded-For` header. Caddy sets that
header to the client's address (it ignores what clients send unless told to trust them).

## Security notes

- The server never parses anything variable: every message is a fixed struct, checked field by
  field. Fuzzed (libFuzzer) with a decode -> encode round-trip check. The exceptions, each
  fuzzed on its own: STUN's attribute list (only walked to check that it fits), the WebSocket
  handshake (HTTP headers, at most 4 KiB, strict) and frames, SIGNAL's blob (never read:
  its length comes from the frame, capped at 4096), and the guest links' HTTP requests and
  card and seats uploads (fuzzed: request heads, the uploads' fields, the PNG's IHDR; the
  rest of the PNG is never read, only served back with nosniff). PUBLISH and the list are fixed
  layouts whose texts are checked character by character.
- The server is not authenticated in v1 (phase 2: signed directory). A spoofed INTRO can at
  most make a peer send PUNCHes (32 bytes, 50 of them) to some address, and only for an id the
  peer has registered or asked for.
- The server sees which public addresses meet which, and when. It never sees keys, device
  names or game data. It logs counts only. The exception is a room its host makes public: beacon
  knows that room's link and what it shows, and tells everybody.

## Server program (repo multitap-org/multitap-beacon, MIT)

- One small C++20 binary (C-like, no auto / lambdas / templates / exceptions), only
  libc + sockets (Linux; other POSIX / Windows later if cheap) + Monocypher (submodule) for the
  cookie and table hashing. Wire format in its own small library (`beacon_wire.h/.cpp`,
  no dependencies) that frontends-common will also use (submodule in piccolo's deps/); it has
  the signaling messages too (`beacon_signaling_encode` / `_decode`). One epoll loop serves the
  UDP sockets and the WebSocket listener (fixed connection pool and room table, allocated at
  start).
- Command line: ports, bind address, table sizes, per-source limits, log level, and
  `--public-address` for a server behind a NAT with port forwarding: senders with private
  addresses (its own LAN, through NAT loopback) are reported with that public IP and their
  own port; replies still go to their real address. Nothing on the wire changes. Logs counts,
  never meeting ids or addresses.
- Ships: README (self-hosting in 5 minutes), systemd unit, Dockerfile, tests (unit + a loopback
  end-to-end: two fake peers register/meet and get each other's address), a libFuzzer target for
  the parser, builds clean with -Wall -Wextra -Werror and ASan/UBSan.
- Default server for piccolo: domain still to be decided by Andrés (the WebRTC plan uses
  beacon.get-piccolo.app: STUN on 55430, signaling at wss://beacon.get-piccolo.app/signal).

## Changes from the first draft

- Renamed (Andrés): the server is **beacon** (was "rendezvous"): repo multitap-org/multitap-beacon,
  binary `beacon`, library `beacon_wire`. The magic is now "MTBC" (was "MTRV") and the meeting
  id's BLAKE2b prefix is "multitap beacon v1" (was "multitap rendezvous v1").
- Exact sizes and offsets written down (BIND/BOUND 36, REGISTER 164, COOKIE 32, REGISTERED 36,
  MEET/INTRO 52, NOT_FOUND/PUNCH 32); REGISTERED has one zero byte between accepted and ttl.
- PUNCH: nonce first, then id (same order as every other message), and the nonce is the MEET's.
- Strict decoding: reserved bytes, padding and unused ids must be zero; count 1-8; accepted 0-8;
  port non-zero; id non-zero.
- Cookie scheme fixed: per-epoch random secret (60 s) + epoch number in the hash, previous epoch
  accepted; REGISTERED carries a fresh cookie (it used to need a COOKIE round trip every time
  the cookie aged out).
- One entry per id and address family, so IPv4-only and IPv6 clients both find a dual-stack host.
- Per-registration INTRO limit (4/s), per-source limits defined by IPv4 address / IPv6 /64,
  overflow bucket for sources that don't fit the table.
- REGISTER and MEET must come from the ENet socket; SECONDARY answers BIND only.
- STUN Binding (for browsers) on PRIMARY and SECONDARY, and on an optional STUN-only port;
  the one reply larger than its request (2026-11-20, WebRTC plan step 2).
- Signaling over WebSocket (types 16-23, rooms with a role byte, end-to-end encrypted blobs),
  2026-11-20, WebRTC plan step 3.
- Public rooms (types 27-29, role 5, refusals 6-8, `/netplay/`), 2026-12-29. Older clients never get the new
  types: only a host that publishes is sent PING_SIGNAL.
