#include "module_trust.hpp"

#include "config.hpp"
#include "crypto.hpp"
#include "detlog.hpp"
#include "win.hpp"

#include <atomic>
#include <cstring>
#include <memory>
#include <mutex>
#include <vector>

namespace module_trust {

namespace {

constexpr size_t MAX_PATH_LEN = 512;
constexpr uint32_t WATCH_INTERVAL_MS = 5000;

std::atomic<uint32_t> g_claimed{0};
std::atomic<HANDLE> g_stop{nullptr};
std::mutex g_watchers_mu;
std::vector<HANDLE> g_watchers;

struct WatchContext {
    HMODULE module = nullptr;
    wchar_t path[MAX_PATH_LEN]{};
    uint8_t digest[32]{};
};

HANDLE stop_event() {
    HANDLE existing = g_stop.load(std::memory_order_acquire);
    if (existing) return existing;
    HANDLE created = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!created) return nullptr;
    HANDLE expected = nullptr;
    if (g_stop.compare_exchange_strong(expected, created, std::memory_order_acq_rel, std::memory_order_acquire)) {
        return created;
    }
    CloseHandle(created);
    return g_stop.load(std::memory_order_acquire);
}

int hex_value(wchar_t c) {
    if (c >= L'0' && c <= L'9') return static_cast<int>(c - L'0');
    if (c >= L'a' && c <= L'f') return static_cast<int>(c - L'a' + 10);
    if (c >= L'A' && c <= L'F') return static_cast<int>(c - L'A' + 10);
    return -1;
}

bool is_separator(wchar_t c) {
    return c == L',' || c == L';' || c == L' ' || c == L'\t' || c == L'\r' || c == L'\n';
}

DWORD WINAPI watcher(LPVOID param) {
    std::unique_ptr<WatchContext> ctx(static_cast<WatchContext*>(param));
    HANDLE stop = stop_event();
    for (;;) {
        if (stop) {
            if (WaitForSingleObject(stop, WATCH_INTERVAL_MS) == WAIT_OBJECT_0) break;
        } else {
            Sleep(WATCH_INTERVAL_MS);
        }
        MEMORY_BASIC_INFORMATION mbi{};
        if (!ctx->module ||
            VirtualQuery(reinterpret_cast<LPCVOID>(ctx->module), &mbi, sizeof(mbi)) != sizeof(mbi) ||
            mbi.State != MEM_COMMIT) {
            break;
        }

        uint8_t now[32]{};
        if (!crypto::sha256_file(ctx->path, now, nullptr)) continue;
        if (std::memcmp(now, ctx->digest, 32) != 0) {
            detlog::det(detlog::DetSource::Emulator, detlog::DetKind::SelfSeen, detlog::DetVerdict::Suspicious,
                        reinterpret_cast<uintptr_t>(ctx->module), 0, 0, 0, 0);
            detlog::fatal("module pin changed on disk");
            break;
        }
    }
    return 0;
}

} // namespace

bool parse_pins(const wchar_t* text, size_t len, uint8_t (*out)[32], size_t cap, size_t& count) {
    count = 0;
    if (!text) return true;
    size_t pos = 0;
    while (pos < len) {
        while (pos < len && is_separator(text[pos])) ++pos;
        if (pos >= len) break;
        size_t begin = pos;
        while (pos < len && !is_separator(text[pos])) ++pos;
        size_t token_len = pos - begin;
        if (token_len != 64 || count >= cap) return false;
        uint8_t digest[32]{};
        for (size_t i = 0; i < 32; ++i) {
            int hi = hex_value(text[begin + i * 2]);
            int lo = hex_value(text[begin + i * 2 + 1]);
            if (hi < 0 || lo < 0) return false;
            digest[i] = static_cast<uint8_t>((hi << 4) | lo);
        }
        std::memcpy(out[count++], digest, 32);
    }
    return true;
}

bool try_claim(uint32_t count) {
    if (count == 0) return true;
    for (;;) {
        uint32_t cur = g_claimed.load(std::memory_order_acquire);
        if (cur > MAX_SLOTS || count > MAX_SLOTS - cur) return false;
        if (g_claimed.compare_exchange_weak(cur, cur + count, std::memory_order_acq_rel,
                                            std::memory_order_acquire)) {
            return true;
        }
    }
}

uint32_t claimed() {
    return g_claimed.load(std::memory_order_acquire);
}

void reset() {
    g_claimed.store(0, std::memory_order_release);
    HANDLE stop = stop_event();
    if (stop) ResetEvent(stop);
}

bool allowed(const wchar_t* path) {
    if (!path) return false;
    const wchar_t* text = config::module_pins();
    size_t len = text ? wcslen(text) : 0;
    if (len == 0) {
        detlog::trace("module unpinned: load allowed");
        return true;
    }

    uint8_t pins[MAX_SLOTS][32]{};
    size_t count = 0;
    if (!parse_pins(text, len, pins, MAX_SLOTS, count) || count == 0) {
        detlog::fatal("module pin list invalid");
        return false;
    }

    uint8_t digest[32]{};
    uint64_t size = 0;
    if (!crypto::sha256_file(path, digest, &size) || size == 0) {
        detlog::fatal("module pin hash failed");
        return false;
    }
    for (size_t i = 0; i < count; ++i) {
        if (std::memcmp(digest, pins[i], 32) == 0) {
            detlog::trace("module pin matched");
            return true;
        }
    }
    detlog::det(detlog::DetSource::Emulator, detlog::DetKind::SelfSeen, detlog::DetVerdict::Confirmed, 0, 0, size, 0, 0);
    detlog::fatal("module pin mismatch");
    return false;
}

void watch(void* module, const wchar_t* path) {
    HMODULE mod = static_cast<HMODULE>(module);
    if (!mod || !path) return;

    auto* ctx = new WatchContext();
    ctx->module = mod;
    size_t n = wcslen(path);
    if (n >= MAX_PATH_LEN) n = MAX_PATH_LEN - 1;
    std::memcpy(ctx->path, path, n * sizeof(wchar_t));
    ctx->path[n] = L'\0';

    if (!crypto::sha256_file(ctx->path, ctx->digest, nullptr)) {
        detlog::fatal("module watcher initial hash failed");
        delete ctx;
        return;
    }

    DWORD tid = 0;
    HANDLE thread = CreateThread(nullptr, 0, watcher, ctx, 0, &tid);
    if (!thread) {
        detlog::fatal("module watcher thread failed");
        delete ctx;
        return;
    }
    {
        std::lock_guard<std::mutex> lock(g_watchers_mu);
        g_watchers.push_back(thread);
    }
}

void stop() {
    HANDLE stop = stop_event();
    if (stop) SetEvent(stop);
    std::vector<HANDLE> threads;
    {
        std::lock_guard<std::mutex> lock(g_watchers_mu);
        threads.swap(g_watchers);
    }
    for (HANDLE thread : threads) {
        WaitForSingleObject(thread, 5000);
        CloseHandle(thread);
    }
}

} // namespace module_trust
