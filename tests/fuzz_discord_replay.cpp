// Runs fuzz_discord without libFuzzer: every byte change and cut of an
// answer, a state file and an address, and random pieces of JSON.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

static uint64_t g_runs = 0;

static void run(const std::string& input)
{
    // A copy of its own, so that a read past the end is one ASan sees.
    std::string exact(input);
    exact.shrink_to_fit();
    LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t*>(exact.data()), exact.size());
    g_runs++;
}

// xorshift64: deterministic, so a failure repeats.
static uint64_t next_random(uint64_t* state)
{
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static void mutate_all(const std::string& sample)
{
    static const char BYTE_VALUES[] = {'\0', '\n', ' ', '"', '\\', '{', '}', '[', ':', '/', '0', '9', 'a', '\x80'};
    for (size_t at = 0; at < sample.size(); at++)
    {
        for (char value : BYTE_VALUES)
        {
            std::string mutated = sample;
            mutated[at] = value;
            run(mutated);
        }
        std::string removed = sample;
        removed.erase(at, 1);
        run(removed);
    }
    for (size_t cut = 0; cut <= sample.size(); cut++)
    {
        run(sample.substr(0, cut));
    }
}

int main()
{
    mutate_all("{\"type\":0,\"content\":\"\",\"embeds\":[{\"id\":\"9\",\"title\":\"a \\\"b\\\\\"}],"
               "\"author\":{\"id\":\"111\"}, \"id\" : \"1234567890123456789\"}\n200");
    mutate_all("{\"message\": \"You are being rate limited.\", \"retry_after\": 0.65, \"global\": false}\n429");
    mutate_all("beacon-discord 1\n7hqelxhbgx2e3 1234567890123456789\nabcdefghijklm 7\n");
    mutate_all("https://discord.com/api/v10/webhooks/1234567890/abcdefghijklmnopqrstuvwxyz_-0123");
    static const char* PIECES[] = {"{", "}", "[", "]", "\"", "\\", ":", ",", " ", "\"id\"", "\"retry_after\"", "123",
                                   "0.5", "\"77\"", "\n", "200", "a"};
    uint64_t state = 0x2545f4914f6cdd1dull;
    for (uint32_t i = 0; i < 500000; i++)
    {
        std::string input = (next_random(&state) & 1) != 0 ? "{" : "";
        uint32_t count = static_cast<uint32_t>(next_random(&state) % 24);
        for (uint32_t p = 0; p < count; p++)
        {
            input += PIECES[next_random(&state) % (sizeof(PIECES) / sizeof(PIECES[0]))];
        }
        run(input + "\n200");
    }
    printf("fuzz_discord_replay: %llu runs, no failures\n", static_cast<unsigned long long>(g_runs));
    return 0;
}
