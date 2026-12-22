#include "zstd.hpp"

#include <algorithm>
#include <cstring>
#include <exception>

namespace zstd {

namespace {

// RFC 8878 §3.1.1.3.2.2 predefined FSE distribution tables
constexpr int16_t kPredefLL[36] = {4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1,  1,  2,  2,
                                   2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1};
constexpr int16_t kPredefML[53] = {1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1,  1,  1,  1,  1,  1,  1, 1,
                                   1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,  1,  1,  1,  1,  1,  1, 1,
                                   1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1};
constexpr int16_t kPredefOF[29] = {1, 1, 1, 1, 1, 1, 2, 2, 2, 1,  1,  1,  1,  1, 1,
                                   1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1};

// RFC 8878 §3.1.1.3.2.1 Literal_Length & Match_Length baselines/bits
constexpr uint32_t kLLBase[36] = {0,  1,  2,   3,   4,   5,    6,    7,    8,    9,     10,    11,
                                  12, 13, 14,  15,  16,  18,   20,   22,   24,   28,    32,    40,
                                  48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536};
constexpr uint8_t kLLBits[36] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,  0,  0,  0,  0,  1,  1,
                                 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

constexpr uint32_t kMLBase[53] = {3,  4,   5,   6,   7,    8,    9,    10,   11,    12,    13,   14, 15, 16,
                                  17, 18,  19,  20,  21,   22,   23,   24,   25,    26,    27,   28, 29, 30,
                                  31, 32,  33,  34,  35,   37,   39,   41,   43,    47,    51,   59, 67, 83,
                                  99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387, 32771, 65539};
constexpr uint8_t kMLBits[53] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,  0,  0,  0,  0,  0,  0, 0,
                                 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

// Reverse bitstream reader (used for Huffman literal streams and sequence streams)
struct RevBitReader {
    const uint8_t* start = nullptr;
    const uint8_t* ptr = nullptr;
    uint64_t container = 0;
    uint32_t bits_consumed = 0; // bits consumed from top of 64-bit container (0..64)

    bool init(const uint8_t* buf, size_t size) {
        if (!buf || size == 0) return false;
        uint8_t last = buf[size - 1];
        if (last == 0) return false;
        start = buf;
        // Find highest set bit in last byte (sentinel)
        int top = 7;
        while ((last & (1u << top)) == 0)
            --top;

        if (size >= 8) {
            ptr = buf + size - 8;
            std::memcpy(&container, ptr, 8);
            bits_consumed = static_cast<uint32_t>(8 - top);
        } else {
            ptr = buf;
            container = 0;
            for (size_t i = 0; i < size; ++i) {
                container |= static_cast<uint64_t>(buf[i]) << (i * 8);
            }
            bits_consumed = static_cast<uint32_t>((8 - size) * 8 + (8 - top));
            container <<= (8 - size) * 8;
        }
        return true;
    }

    void reload() {
        if (bits_consumed >= 64) return;
        size_t bytes_used = bits_consumed >> 3;
        if (bytes_used == 0) return;
        size_t avail = static_cast<size_t>(ptr - start);
        if (avail >= bytes_used) {
            ptr -= bytes_used;
            std::memcpy(&container, ptr, 8);
            bits_consumed &= 7u;
        } else if (avail > 0) {
            ptr = start;
            std::memcpy(&container, ptr, 8);
            bits_consumed -= static_cast<uint32_t>(avail * 8);
        }
    }

    uint32_t peek_bits(uint32_t n) const {
        if (n == 0) return 0;
        return static_cast<uint32_t>((container << bits_consumed) >> (64 - n));
    }

    bool read_bits(uint32_t n, uint32_t& out) {
        if (n == 0) {
            out = 0;
            return true;
        }
        reload();
        if (bits_consumed + n > 64) return false;
        out = peek_bits(n);
        bits_consumed += n;
        return true;
    }

    bool finished() {
        reload();
        return ptr == start && bits_consumed == 64;
    }
};

// Forward LSB-first bit reader (used for FSE table headers)
struct FwdBitReader {
    const uint8_t* data = nullptr;
    size_t size = 0;
    size_t pos = 0;
    uint64_t val = 0;
    uint32_t bit_pos = 0;

    void refill() {
        while (bit_pos <= 56 && pos < size) {
            val |= static_cast<uint64_t>(data[pos++]) << bit_pos;
            bit_pos += 8;
        }
    }

    bool read_bits(uint32_t n, uint32_t& out) {
        if (n == 0) {
            out = 0;
            return true;
        }
        if (bit_pos < n) refill();
        if (bit_pos < n) return false;
        out = static_cast<uint32_t>(val & ((1ULL << n) - 1));
        val >>= n;
        bit_pos -= n;
        return true;
    }

    size_t bytes_read() const {
        return pos - (bit_pos >> 3);
    }
};

struct FseEntry {
    uint16_t new_state;
    uint8_t symbol;
    uint8_t nb_bits;
};

struct FseTable {
    uint32_t accuracy_log = 0;
    std::vector<FseEntry> entries;
    bool is_rle = false;
    uint8_t rle_sym = 0;

    void set_rle(uint8_t sym) {
        is_rle = true;
        rle_sym = sym;
        accuracy_log = 0;
        entries.clear();
    }

    bool build(const int16_t* norm, uint32_t max_sym, uint32_t al) {
        if (al > 15) return false;
        is_rle = false;
        accuracy_log = al;
        const uint32_t table_size = 1u << al;
        entries.resize(table_size);

        std::vector<uint8_t> symbols(table_size);
        std::vector<uint32_t> sym_next(max_sym + 1, 0);
        uint32_t high_threshold = table_size - 1;

        for (uint32_t s = 0; s <= max_sym; ++s) {
            if (norm[s] == -1) {
                symbols[high_threshold--] = static_cast<uint8_t>(s);
                sym_next[s] = 1;
            } else if (norm[s] > 0) {
                sym_next[s] = static_cast<uint32_t>(norm[s]);
            }
        }

        const uint32_t mask = table_size - 1;
        const uint32_t step = (table_size >> 1) + (table_size >> 3) + 3;
        uint32_t pos = 0;
        for (uint32_t s = 0; s <= max_sym; ++s) {
            if (norm[s] <= 0) continue;
            for (int16_t i = 0; i < norm[s]; ++i) {
                symbols[pos] = static_cast<uint8_t>(s);
                do {
                    pos = (pos + step) & mask;
                } while (pos > high_threshold);
            }
        }
        if (pos != 0) return false;

        for (uint32_t u = 0; u < table_size; ++u) {
            uint8_t s = symbols[u];
            uint32_t next_occ = sym_next[s]++;
            uint32_t nb = al;
            uint32_t v = next_occ;
            while (v > 1) {
                v >>= 1;
                --nb;
            }
            // Wait: RFC 8878 §4.1.1: nbBits = accuracyLog - floor(log2(next_occ))
            uint32_t base = (next_occ << nb) - table_size;
            entries[u] = FseEntry{static_cast<uint16_t>(base), s, static_cast<uint8_t>(nb)};
        }
        return true;
    }

    bool read_from_stream(const uint8_t* src, size_t max_len, uint32_t max_sym_limit, uint32_t max_al,
                          size_t& consumed) {
        FwdBitReader br{src, max_len, 0, 0, 0};
        uint32_t al_raw = 0;
        if (!br.read_bits(4, al_raw)) return false;
        uint32_t al = al_raw + 5;
        if (al > max_al) return false;

        int32_t remaining = 1 << al;
        int16_t norm[256]{};
        uint32_t sym = 0;
        bool prev_zero = false;

        while (remaining > 0 && sym <= max_sym_limit) {
            if (prev_zero) {
                uint32_t rep = 0;
                uint32_t ext = 0;
                do {
                    if (!br.read_bits(2, ext)) return false;
                    rep += ext;
                } while (ext == 3);
                sym += rep;
                if (sym > max_sym_limit + 1) return false;
                prev_zero = false;
                if (sym > max_sym_limit) break;
            }
            uint32_t max_bits = 0;
            {
                uint32_t v = static_cast<uint32_t>(remaining + 1);
                while (v > 0) {
                    ++max_bits;
                    v >>= 1;
                }
            }
            uint32_t thresh = (1u << max_bits) - 1u - static_cast<uint32_t>(remaining + 1);
            uint32_t val = 0;
            if (!br.read_bits(max_bits - 1, val)) return false;
            if (val >= thresh) {
                uint32_t extra = 0;
                if (!br.read_bits(1, extra)) return false;
                val += (extra << (max_bits - 1));
                if (val >= (1u << (max_bits - 1))) val -= thresh;
            }
            int32_t prob = static_cast<int32_t>(val) - 1;
            norm[sym++] = static_cast<int16_t>(prob);
            if (prob == -1)
                remaining -= 1;
            else
                remaining -= prob;
            prev_zero = (prob == 0);
        }
        if (remaining != 0 || sym == 0) return false;
        consumed = br.bytes_read();
        return build(norm, sym - 1, al);
    }
};

struct HuffTable {
    static constexpr uint32_t MAX_BITS = 11;
    uint32_t max_bits = 0;
    std::vector<uint8_t> syms;
    std::vector<uint8_t> lens;

    bool build(const uint8_t* num_bits, uint32_t num_syms) {
        max_bits = 0;
        uint32_t counts[MAX_BITS + 1]{};
        for (uint32_t s = 0; s < num_syms; ++s) {
            if (num_bits[s] > MAX_BITS) return false;
            if (num_bits[s] > 0) {
                ++counts[num_bits[s]];
                if (num_bits[s] > max_bits) max_bits = num_bits[s];
            }
        }
        if (max_bits == 0) return false;

        // Zstd assigns Huffman codes from longest length to shortest (RFC 8878 §4.2.2)
        // In a table indexed by `max_bits` MSB-first bits from RevBitReader:
        // Wait: RFC 8878 §4.2.2 assigns codes starting at rank[max_bits] = 0, incrementing by 1,
        // shifting right by 1 for shorter lengths.
        uint32_t rank_start[MAX_BITS + 2]{};
        uint32_t current = 0;
        for (uint32_t len = max_bits; len >= 1; --len) {
            rank_start[len] = current;
            current += counts[len] << (max_bits - len);
        }
        if (current != (1u << max_bits)) return false;

        syms.resize(size_t{1} << max_bits);
        lens.resize(size_t{1} << max_bits);
        for (uint32_t s = 0; s < num_syms; ++s) {
            uint32_t len = num_bits[s];
            if (len == 0) continue;
            uint64_t span = 1ULL << (max_bits - len);
            uint64_t start = rank_start[len];
            rank_start[len] += static_cast<uint32_t>(span);
            for (uint64_t i = 0; i < span; ++i) {
                syms[start + i] = static_cast<uint8_t>(s);
                lens[start + i] = static_cast<uint8_t>(len);
            }
        }
        return true;
    }

    bool decode_stream(const uint8_t* src, size_t src_len, uint8_t* dst, size_t dst_cap,
                       size_t regen_size) const {
        if (!dst || regen_size > dst_cap) return false;
        RevBitReader br;
        if (!br.init(src, src_len)) return false;
        for (size_t i = 0; i < regen_size; ++i) {
            br.reload();
            uint32_t idx = br.peek_bits(max_bits);
            uint8_t len = lens[idx];
            if (br.bits_consumed + len > 64) return false;
            dst[i] = syms[idx];
            br.bits_consumed += len;
        }
        return br.finished();
    }
};

bool decode_huffman_tree(const uint8_t* src, size_t src_len, HuffTable& out, size_t& consumed) {
    if (src_len == 0) return false;
    uint8_t hdr = src[0];
    uint8_t weights[256]{};
    uint32_t num_weights = 0;

    if (hdr < 128) {
        size_t comp_len = hdr;
        if (1 + comp_len > src_len) return false;
        FseTable fse;
        size_t fse_hdr_len = 0;
        if (!fse.read_from_stream(src + 1, comp_len, 12, 6, fse_hdr_len)) return false;
        if (fse_hdr_len > comp_len) return false;

        RevBitReader br;
        if (!br.init(src + 1 + fse_hdr_len, comp_len - fse_hdr_len)) return false;
        uint32_t st1 = 0, st2 = 0;
        if (!br.read_bits(fse.accuracy_log, st1) || !br.read_bits(fse.accuracy_log, st2)) return false;

        for (;;) {
            if (num_weights >= 255) return false;
            const auto& e1 = fse.entries[st1];
            weights[num_weights++] = e1.symbol;
            uint32_t b1 = 0;
            if (!br.read_bits(e1.nb_bits, b1)) {
                // Last state: output st2 symbol and stop
                if (num_weights >= 255) return false;
                weights[num_weights++] = fse.entries[st2].symbol;
                break;
            }
            st1 = e1.new_state + b1;

            if (num_weights >= 255) return false;
            const auto& e2 = fse.entries[st2];
            weights[num_weights++] = e2.symbol;
            uint32_t b2 = 0;
            if (!br.read_bits(e2.nb_bits, b2)) {
                if (num_weights >= 255) return false;
                weights[num_weights++] = fse.entries[st1].symbol;
                break;
            }
            st2 = e2.new_state + b2;
        }
        consumed = 1 + comp_len;
    } else {
        num_weights = hdr - 127;
        size_t bytes = (num_weights + 1) / 2;
        if (1 + bytes > src_len) return false;
        for (uint32_t i = 0; i < num_weights; ++i) {
            uint8_t b = src[1 + (i >> 1)];
            weights[i] = (i & 1) ? (b & 0x0F) : (b >> 4);
        }
        consumed = 1 + bytes;
    }

    uint32_t weight_sum = 0;
    for (uint32_t i = 0; i < num_weights; ++i) {
        if (weights[i] > 11) return false;
        if (weights[i] > 0) weight_sum += 1u << (weights[i] - 1);
    }
    if (weight_sum == 0) return false;

    uint32_t max_bits = 0;
    {
        uint32_t v = weight_sum;
        while (v > 0) {
            ++max_bits;
            v >>= 1;
        }
    }
    uint32_t total = 1u << max_bits;
    uint32_t rest = total - weight_sum;
    if (rest == 0 || (rest & (rest - 1)) != 0) return false;

    uint32_t last_weight = 1;
    while ((1u << (last_weight - 1)) != rest)
        ++last_weight;
    weights[num_weights++] = static_cast<uint8_t>(last_weight);

    uint8_t num_bits[256]{};
    for (uint32_t i = 0; i < num_weights; ++i) {
        num_bits[i] = (weights[i] == 0) ? 0 : static_cast<uint8_t>(max_bits + 1 - weights[i]);
    }
    return out.build(num_bits, num_weights);
}

struct BlockContext {
    HuffTable huff;
    bool has_huff = false;
    FseTable ll_fse, of_fse, ml_fse;
    bool has_ll = false, has_of = false, has_ml = false;
    uint32_t rep[3] = {1, 4, 8};
};

bool decode_compressed_block(const uint8_t* src, size_t src_len, std::vector<uint8_t>& out, size_t max_window,
                             size_t output_cap, BlockContext& ctx, size_t frame_start) {
    if (src_len == 0) return false;
    auto can_grow = [&](size_t extra) {
        return extra <= output_cap && out.size() <= output_cap - extra;
    };
    size_t pos = 0;

    // 1. Literals section
    uint8_t lit_hdr0 = src[pos];
    uint8_t lit_type = lit_hdr0 & 3;
    uint8_t size_fmt = (lit_hdr0 >> 2) & 3;
    std::vector<uint8_t> literals;

    if (lit_type == 0 || lit_type == 1) {
        uint32_t regen_size = 0;
        if ((size_fmt & 1) == 0) {
            regen_size = lit_hdr0 >> 3;
            pos += 1;
        } else if (size_fmt == 1) {
            if (pos + 2 > src_len) return false;
            regen_size = (lit_hdr0 >> 4) | (static_cast<uint32_t>(src[pos + 1]) << 4);
            pos += 2;
        } else {
            if (pos + 3 > src_len) return false;
            regen_size = (lit_hdr0 >> 4) | (static_cast<uint32_t>(src[pos + 1]) << 4) |
                         (static_cast<uint32_t>(src[pos + 2]) << 12);
            pos += 3;
        }
        if (lit_type == 0) {
            if (pos + regen_size > src_len) return false;
            literals.assign(src + pos, src + pos + regen_size);
            pos += regen_size;
        } else {
            if (pos + 1 > src_len) return false;
            literals.assign(regen_size, src[pos]);
            pos += 1;
        }
    } else {
        uint32_t regen_size = 0, comp_size = 0;
        bool four_streams = (size_fmt != 0);
        if (size_fmt == 0 || size_fmt == 1) {
            if (pos + 3 > src_len) return false;
            uint32_t v =
                src[pos] | (static_cast<uint32_t>(src[pos + 1]) << 8) | (static_cast<uint32_t>(src[pos + 2]) << 16);
            regen_size = (v >> 4) & 0x3FF;
            comp_size = (v >> 14) & 0x3FF;
            pos += 3;
        } else if (size_fmt == 2) {
            if (pos + 4 > src_len) return false;
            uint32_t v = src[pos] | (static_cast<uint32_t>(src[pos + 1]) << 8) |
                         (static_cast<uint32_t>(src[pos + 2]) << 16) | (static_cast<uint32_t>(src[pos + 3]) << 24);
            regen_size = (v >> 4) & 0x3FFF;
            comp_size = (v >> 18) & 0x3FFF;
            pos += 4;
        } else {
            if (pos + 5 > src_len) return false;
            uint64_t v = static_cast<uint64_t>(src[pos]) | (static_cast<uint64_t>(src[pos + 1]) << 8) |
                         (static_cast<uint64_t>(src[pos + 2]) << 16) | (static_cast<uint64_t>(src[pos + 3]) << 24) |
                         (static_cast<uint64_t>(src[pos + 4]) << 32);
            regen_size = static_cast<uint32_t>((v >> 4) & 0x3FFFF);
            comp_size = static_cast<uint32_t>((v >> 22) & 0x3FFFF);
            pos += 5;
        }
        if (pos + comp_size > src_len) return false;
        const uint8_t* lit_data = src + pos;
        pos += comp_size;

        size_t tree_bytes = 0;
        if (lit_type == 2) {
            if (!decode_huffman_tree(lit_data, comp_size, ctx.huff, tree_bytes)) return false;
            ctx.has_huff = true;
        } else if (!ctx.has_huff) {
            return false;
        }

        const uint8_t* stream_ptr = lit_data + tree_bytes;
        size_t stream_len = comp_size - tree_bytes;
        if (four_streams) {
            // RFC 8878 3.1.1.3.1.6: four-stream mode requires regenerated size >= 6.
            if (regen_size < 6) return false;
            size_t q = (regen_size + 3) / 4;
            if (3 * q > regen_size || stream_len < 6) return false;
        }
        literals.resize(regen_size);

        if (!four_streams) {
            if (!ctx.huff.decode_stream(stream_ptr, stream_len, literals.data(), literals.size(), regen_size)) {
                return false;
            }
        } else {
            uint16_t s1 = 0, s2 = 0, s3 = 0;
            std::memcpy(&s1, stream_ptr, 2);
            std::memcpy(&s2, stream_ptr + 2, 2);
            std::memcpy(&s3, stream_ptr + 4, 2);
            if (6ULL + s1 + s2 + s3 > stream_len) return false;
            size_t s4 = stream_len - 6 - s1 - s2 - s3;
            size_t q = (regen_size + 3) / 4;
            size_t len4 = regen_size - 3 * q;
            const uint8_t* p1 = stream_ptr + 6;
            const uint8_t* p2 = p1 + s1;
            const uint8_t* p3 = p2 + s2;
            const uint8_t* p4 = p3 + s3;
            if (!ctx.huff.decode_stream(p1, s1, literals.data(), q, q)) return false;
            if (!ctx.huff.decode_stream(p2, s2, literals.data() + q, q, q)) return false;
            if (!ctx.huff.decode_stream(p3, s3, literals.data() + 2 * q, q, q)) return false;
            if (!ctx.huff.decode_stream(p4, s4, literals.data() + 3 * q, len4, len4)) return false;
        }
    }

    // 2. Sequences section
    if (pos >= src_len) return false;
    uint32_t num_seq = 0;
    uint8_t b0 = src[pos++];
    if (b0 == 0) {
        num_seq = 0;
    } else if (b0 < 128) {
        num_seq = b0;
    } else if (b0 < 255) {
        if (pos >= src_len) return false;
        num_seq = ((static_cast<uint32_t>(b0) - 128) << 8) + src[pos++];
    } else {
        if (pos + 2 > src_len) return false;
        num_seq = src[pos] + (static_cast<uint32_t>(src[pos + 1]) << 8) + 0x7F00u;
        pos += 2;
    }

    if (num_seq == 0) {
        if (!can_grow(literals.size())) return false;
        out.insert(out.end(), literals.begin(), literals.end());
        return true;
    }

    if (pos >= src_len) return false;
    uint8_t modes = src[pos++];
    if ((modes & 3) != 0) return false;

    auto load_fse = [&](uint8_t mode, FseTable& tbl, bool& has_tbl, const int16_t* predef, uint32_t predef_max,
                        uint32_t predef_al, uint32_t max_sym, uint32_t max_al) -> bool {
        if (mode == 0) {
            has_tbl = true;
            return tbl.build(predef, predef_max, predef_al);
        } else if (mode == 1) {
            if (pos >= src_len) return false;
            tbl.set_rle(src[pos++]);
            has_tbl = true;
            return true;
        } else if (mode == 2) {
            size_t used = 0;
            if (!tbl.read_from_stream(src + pos, src_len - pos, max_sym, max_al, used)) return false;
            pos += used;
            has_tbl = true;
            return true;
        } else {
            return has_tbl;
        }
    };

    if (!load_fse((modes >> 6) & 3, ctx.ll_fse, ctx.has_ll, kPredefLL, 35, 6, 35, 9)) return false;
    if (!load_fse((modes >> 4) & 3, ctx.of_fse, ctx.has_of, kPredefOF, 28, 5, 31, 8)) return false;
    if (!load_fse((modes >> 2) & 3, ctx.ml_fse, ctx.has_ml, kPredefML, 52, 6, 52, 9)) return false;

    RevBitReader br;
    if (!br.init(src + pos, src_len - pos)) return false;

    uint32_t ll_st = 0, of_st = 0, ml_st = 0;
    if (!br.read_bits(ctx.ll_fse.accuracy_log, ll_st)) return false;
    if (!br.read_bits(ctx.of_fse.accuracy_log, of_st)) return false;
    if (!br.read_bits(ctx.ml_fse.accuracy_log, ml_st)) return false;

    size_t lit_pos = 0;
    for (uint32_t i = 0; i < num_seq; ++i) {
        uint8_t ll_code = ctx.ll_fse.is_rle ? ctx.ll_fse.rle_sym : ctx.ll_fse.entries[ll_st].symbol;
        uint8_t of_code = ctx.of_fse.is_rle ? ctx.of_fse.rle_sym : ctx.of_fse.entries[of_st].symbol;
        uint8_t ml_code = ctx.ml_fse.is_rle ? ctx.ml_fse.rle_sym : ctx.ml_fse.entries[ml_st].symbol;
        if (ll_code >= 36 || ml_code >= 53 || of_code >= 32) return false;

        uint32_t of_ext = 0, ml_ext = 0, ll_ext = 0;
        if (!br.read_bits(of_code, of_ext)) return false;
        if (!br.read_bits(kMLBits[ml_code], ml_ext)) return false;
        if (!br.read_bits(kLLBits[ll_code], ll_ext)) return false;

        uint32_t lit_len = kLLBase[ll_code] + ll_ext;
        uint32_t match_len = kMLBase[ml_code] + ml_ext;
        uint32_t offset_val = (1u << of_code) + of_ext;

        uint32_t offset = 0;
        if (offset_val > 3) {
            offset = offset_val - 3;
            ctx.rep[2] = ctx.rep[1];
            ctx.rep[1] = ctx.rep[0];
            ctx.rep[0] = offset;
        } else {
            uint32_t idx = offset_val - 1 + (lit_len == 0 ? 1 : 0);
            if (idx == 0) {
                offset = ctx.rep[0];
            } else if (idx == 3) {
                offset = ctx.rep[0] - 1;
                if (offset == 0) return false;
                ctx.rep[2] = ctx.rep[1];
                ctx.rep[1] = ctx.rep[0];
                ctx.rep[0] = offset;
            } else {
                offset = ctx.rep[idx];
                if (idx == 2) ctx.rep[2] = ctx.rep[1];
                ctx.rep[1] = ctx.rep[0];
                ctx.rep[0] = offset;
            }
        }

        if (lit_pos + lit_len > literals.size()) return false;
        if (lit_len > 0) {
            if (!can_grow(lit_len)) return false;
            out.insert(out.end(), literals.data() + lit_pos, literals.data() + lit_pos + lit_len);
            lit_pos += lit_len;
        }
        if (offset == 0 || offset > out.size() - frame_start || offset > max_window) return false;
        if (!can_grow(match_len)) return false;
        size_t m_src = out.size() - offset;
        if (offset >= match_len) {
            size_t m_dst = out.size();
            out.resize(m_dst + match_len);
            std::memcpy(out.data() + m_dst, out.data() + m_src, match_len);
        } else {
            for (uint32_t k = 0; k < match_len; ++k) {
                out.push_back(out[m_src + k]);
            }
        }

        if (i + 1 < num_seq) {
            if (!ctx.ll_fse.is_rle) {
                const auto& e = ctx.ll_fse.entries[ll_st];
                uint32_t b = 0;
                if (!br.read_bits(e.nb_bits, b)) return false;
                ll_st = e.new_state + b;
            }
            if (!ctx.ml_fse.is_rle) {
                const auto& e = ctx.ml_fse.entries[ml_st];
                uint32_t b = 0;
                if (!br.read_bits(e.nb_bits, b)) return false;
                ml_st = e.new_state + b;
            }
            if (!ctx.of_fse.is_rle) {
                const auto& e = ctx.of_fse.entries[of_st];
                uint32_t b = 0;
                if (!br.read_bits(e.nb_bits, b)) return false;
                of_st = e.new_state + b;
            }
        }
    }

    if (!br.finished()) return false;
    if (lit_pos < literals.size()) {
        if (!can_grow(literals.size() - lit_pos)) return false;
        out.insert(out.end(), literals.data() + lit_pos, literals.data() + literals.size());
    }
    return true;
}

} // namespace

namespace {

constexpr size_t kMaxDecompressedBytes = size_t{512} * 1024 * 1024;

bool decompress_impl(const uint8_t* src, size_t src_len, std::vector<uint8_t>& out, size_t expected_size) {
    if (!src || src_len < 4) return false;
    if (expected_size > kMaxDecompressedBytes) return false;
    const size_t output_cap = expected_size ? expected_size : kMaxDecompressedBytes;
    auto can_grow = [&](size_t extra) {
        return extra <= output_cap && out.size() <= output_cap - extra;
    };
    out.clear();
    if (expected_size > 0) out.reserve(expected_size);

    size_t pos = 0;
    while (pos < src_len) {
        if (pos + 4 > src_len) return false;
        uint32_t magic = 0;
        std::memcpy(&magic, src + pos, 4);
        pos += 4;

        // Skippable frame
        if ((magic & 0xFFFFFFF0u) == 0x184D2A50u) {
            if (pos + 4 > src_len) return false;
            uint32_t skip_sz = 0;
            std::memcpy(&skip_sz, src + pos, 4);
            pos += 4;
            if (pos + skip_sz > src_len) return false;
            pos += skip_sz;
            continue;
        }
        if (magic != 0xFD2FB528u) return false;
        if (pos >= src_len) return false;

        uint8_t fhd = src[pos++];
        uint32_t fcs_flag = (fhd >> 6) & 3;
        bool single_seg = ((fhd >> 5) & 1) != 0;
        if ((fhd & 0x18) != 0) return false; // unused/reserved bits must be 0
        bool has_checksum = ((fhd >> 2) & 1) != 0;
        uint32_t did_flag = fhd & 3;
        if (did_flag != 0) return false; // external dictionary not used

        uint64_t window_size = 0;
        if (!single_seg) {
            if (pos >= src_len) return false;
            uint8_t wd = src[pos++];
            uint32_t exp = 10 + (wd >> 3);
            uint64_t mant = wd & 7;
            window_size = (1ULL << exp) + ((1ULL << (exp - 3)) * mant);
        }

        uint32_t fcs_bytes = 0;
        if (fcs_flag == 0)
            fcs_bytes = single_seg ? 1 : 0;
        else if (fcs_flag == 1)
            fcs_bytes = 2;
        else if (fcs_flag == 2)
            fcs_bytes = 4;
        else
            fcs_bytes = 8;

        if (pos + fcs_bytes > src_len) return false;
        uint64_t fcs = 0;
        if (fcs_bytes > 0) {
            std::memcpy(&fcs, src + pos, fcs_bytes);
            if (fcs_bytes == 2) fcs += 256;
            pos += fcs_bytes;
            if (single_seg) window_size = std::max<uint64_t>(fcs, 1024);
        }
        if (window_size == 0) window_size = 1ULL << 27;

        BlockContext ctx;
        size_t frame_start = out.size();
        for (;;) {
            if (pos + 3 > src_len) return false;
            uint32_t bh =
                src[pos] | (static_cast<uint32_t>(src[pos + 1]) << 8) | (static_cast<uint32_t>(src[pos + 2]) << 16);
            pos += 3;
            bool last_block = (bh & 1) != 0;
            uint32_t btype = (bh >> 1) & 3;
            uint32_t bsize = bh >> 3;

            if (btype == 0) {
                if (pos + bsize > src_len) return false;
                if (!can_grow(bsize)) return false;
                out.insert(out.end(), src + pos, src + pos + bsize);
                pos += bsize;
            } else if (btype == 1) {
                if (pos >= src_len) return false;
                if (!can_grow(bsize)) return false;
                out.insert(out.end(), bsize, src[pos++]);
            } else if (btype == 2) {
                if (pos + bsize > src_len) return false;
                if (!decode_compressed_block(src + pos, bsize, out, static_cast<size_t>(window_size), output_cap,
                                             ctx, frame_start)) {
                    return false;
                }
                pos += bsize;
            } else {
                return false;
            }
            if (last_block) break;
        }

        if (fcs_bytes > 0 && (out.size() - frame_start) != fcs) return false;
        if (has_checksum) {
            if (pos + 4 > src_len) return false;
            pos += 4;
        }
    }

    if (expected_size > 0 && out.size() != expected_size) return false;
    return true;
}

} // namespace

bool decompress(const uint8_t* src, size_t src_len, std::vector<uint8_t>& out, size_t expected_size) {
    try {
        return decompress_impl(src, src_len, out, expected_size);
    } catch (const std::exception&) {
        out.clear();
        return false;
    }
}

} // namespace zstd
