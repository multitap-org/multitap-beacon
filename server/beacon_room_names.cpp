// beacon_room_names: see beacon_room_names.h.

#include "beacon_room_names.h"

#include <cstdio>

static constexpr uint32_t WORDS = 5;    // of each kind per letter

struct Letter
{
    const char* first[WORDS];
    const char* second[WORDS];
};

// Friendly words only, and every pair has to be: all 25 of a letter are used.
static constexpr Letter LETTERS[] = {
    {{"Agile", "Amber", "Artful", "Awake", "Azure"}, {"Albatross", "Alpaca", "Antelope", "Armadillo", "Axolotl"}},
    {{"Bold", "Brave", "Breezy", "Bright", "Bubbly"}, {"Badger", "Beaver", "Bison", "Bobcat", "Butterfly"}},
    {{"Calm", "Cheery", "Clever", "Cosmic", "Curious"}, {"Capybara", "Caribou", "Cheetah", "Chinchilla", "Coyote"}},
    {{"Daring", "Dashing", "Dazzling", "Dreamy", "Dynamic"}, {"Dingo", "Dolphin", "Dormouse", "Dove", "Dragonfly"}},
    {{"Eager", "Earnest", "Electric", "Elegant", "Epic"}, {"Eagle", "Echidna", "Egret", "Elk", "Ermine"}},
    {{"Fancy", "Fearless", "Festive", "Fluffy", "Friendly"}, {"Falcon", "Ferret", "Finch", "Firefly", "Flamingo"}},
    {{"Gentle", "Giddy", "Gleeful", "Golden", "Groovy"}, {"Gazelle", "Gecko", "Gerbil", "Gibbon", "Giraffe"}},
    {{"Happy", "Hardy", "Hasty", "Heroic", "Humble"}, {"Hamster", "Hare", "Hedgehog", "Heron", "Hummingbird"}},
    {{"Icy", "Ideal", "Indigo", "Inventive", "Ivory"}, {"Ibex", "Ibis", "Iguana", "Impala", "Inchworm"}},
    {{"Jaunty", "Jazzy", "Jolly", "Jovial", "Joyful"}, {"Jackal", "Jackalope", "Jackdaw", "Jaguar", "Jay"}},
    {{"Keen", "Kind", "Kindred", "Kinetic", "Knightly"}, {"Kakapo", "Kestrel", "Kingfisher", "Kiwi", "Koala"}},
    {{"Lively", "Loyal", "Lucky", "Lunar", "Lyrical"}, {"Ladybird", "Lemur", "Leopard", "Llama", "Lynx"}},
    {{"Magic", "Mellow", "Merry", "Mighty", "Misty"}, {"Macaw", "Magpie", "Manatee", "Marmot", "Meerkat"}},
    {{"Neat", "Nifty", "Nimble", "Noble", "Nocturnal"}, {"Narwhal", "Newt", "Nightingale", "Numbat", "Nuthatch"}},
    {{"Orange", "Orbital", "Orderly", "Outgoing", "Overjoyed"}, {"Ocelot", "Octopus", "Oriole", "Osprey", "Otter"}},
    {{"Peppy", "Playful", "Plucky", "Polite", "Proud"}, {"Pangolin", "Parrot", "Pelican", "Penguin", "Puffin"}},
    {{"Radiant", "Rapid", "Regal", "Rosy", "Rustic"}, {"Raccoon", "Raven", "Reindeer", "Roadrunner", "Robin"}},
    {{"Serene", "Sleepy", "Snappy", "Sunny", "Swift"}, {"Salamander", "Seahorse", "Sparrow", "Squirrel", "Swan"}},
    {{"Tidy", "Tireless", "Tranquil", "Trusty", "Twinkling"}, {"Tamarin", "Tapir", "Toucan", "Turtle", "Terrapin"}},
    {{"Valiant", "Velvet", "Vibrant", "Vigilant", "Vivid"}, {"Vicuna", "Viper", "Viscacha", "Vole", "Vulture"}},
    {{"Warm", "Whimsical", "Wise", "Witty", "Wondrous"}, {"Wallaby", "Walrus", "Weasel", "Wolverine", "Wombat"}},
    {{"Zany", "Zappy", "Zealous", "Zesty", "Zippy"}, {"Zebra", "Zebrafish", "Zebu", "Zonkey", "Zorilla"}},
};
static constexpr uint32_t LETTER_COUNT = sizeof(LETTERS) / sizeof(LETTERS[0]);

uint32_t beacon_room_name_count()
{
    return LETTER_COUNT * WORDS * WORDS;
}

void beacon_room_name(uint32_t index, char* out)
{
    index %= beacon_room_name_count();
    const Letter* letter = &LETTERS[index / (WORDS * WORDS)];
    uint32_t pair = index % (WORDS * WORDS);
    snprintf(out, BEACON_ROOM_MAX_NAME + 1, "%s %s", letter->first[pair / WORDS], letter->second[pair % WORDS]);
}

uint32_t beacon_room_name_first(const BeaconId* meeting)
{
    // The meeting id is a hash already.
    uint32_t value = static_cast<uint32_t>(meeting->bytes[0]) | static_cast<uint32_t>(meeting->bytes[1]) << 8 |
                     static_cast<uint32_t>(meeting->bytes[2]) << 16;
    return value % beacon_room_name_count();
}
