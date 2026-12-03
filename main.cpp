// jpegfp — извлечение отпечатка JPEG по методу Хатунцева/Лизоркина (ТиПСЭ №3, 2014).
// Только извлечение: разбор файла, хэши параметров, JSON. Сравнение и работа с БД — в отдельных утилитах.
// Параметры: DQT/DHT изображения и эскиза, EXIF (структура и раскладка), сегменты, MakerNote.
// C++20, без внешних зависимостей (stb_image.h — только для справочного сравнения эскиза).

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cmath>
#include <concepts>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

// Декодер нужен только для информационного сравнения эскиза с изображением.
#define STB_IMAGE_IMPLEMENTATION
#define STBI_ONLY_JPEG
#define STBI_NO_STDIO
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"
#pragma GCC diagnostic ignored "-Wimplicit-fallthrough"
#endif
#include "third_party/stb_image.h"
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

namespace fs = std::filesystem;
using Bytes = std::vector<uint8_t>;
using namespace std::string_literals;

struct ExtractError : std::runtime_error {               // code — машиночитаемый: io_error | not_jpeg | parse_error
    std::string code;
    ExtractError(std::string c, const std::string& msg) : std::runtime_error(msg), code(std::move(c)) {}
};

// ───────────────────────────── SHA-256 ─────────────────────────────
class Sha256 {
    uint32_t h_[8]{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    uint8_t buf_[64]{};
    size_t blen_ = 0;
    uint64_t total_ = 0;
    static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
    void block(const uint8_t* p) {
        static const uint32_t K[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
        uint32_t w[64];
        for (int i = 0; i < 16; ++i)
            w[i] = uint32_t(p[4 * i]) << 24 | uint32_t(p[4 * i + 1]) << 16 | uint32_t(p[4 * i + 2]) << 8 | p[4 * i + 3];
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4], f = h_[5], g = h_[6], hh = h_[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t t1 = hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
            uint32_t t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d; h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += hh;
    }
public:
    void update(const uint8_t* p, size_t n) {
        total_ += n;
        while (n) {
            size_t k = std::min(n, 64 - blen_);
            std::memcpy(buf_ + blen_, p, k);
            blen_ += k; p += k; n -= k;
            if (blen_ == 64) { block(buf_); blen_ = 0; }
        }
    }
    std::string finish() {
        uint64_t bits = total_ * 8;
        uint8_t b = 0x80;
        update(&b, 1);
        b = 0;
        while (blen_ != 56) update(&b, 1);
        uint8_t l[8];
        for (int i = 0; i < 8; ++i) l[i] = uint8_t(bits >> (56 - 8 * i));
        update(l, 8);
        char out[65];
        for (int i = 0; i < 8; ++i) std::snprintf(out + 8 * i, 9, "%08x", h_[i]);
        return out;
    }
};
static std::string sha256(const Bytes& d) { Sha256 s; s.update(d.data(), d.size()); return s.finish(); }

// ───────────────────────────── Разбор JPEG / EXIF ─────────────────────────────
struct Jpeg {
    Bytes dqt, dht;                // конкатенация полезной нагрузки всех DQT / DHT сегментов (в порядке файла)
    std::string seg;               // последовательность сегментов: "D8 E1:Exif DB DB C0 C4 ... DA D9 +TRAIL"
    int w = 0, h = 0, sof = 0, restart = 0, quality = 0;
    std::string sampling;          // например "22/11/11" (HV-факторы компонент)
    std::string exif, endian;      // каноническая строка структуры EXIF: "II;IFD0:010F:2;..."
    std::string make, model, software;
    size_t tiffBase = 0;           // абсолютное смещение TIFF-заголовка в файле
    uint32_t thumbOff = 0, thumbLen = 0;
    // строгие параметры 7 и 8
    struct IfdRec { std::string name; size_t off; unsigned cnt; };
    std::vector<IfdRec> ifds;      // IFD в порядке обхода: смещение и число записей (длина = 2+12*cnt+4)
    bool hasMn = false;
    size_t mnOff = 0, mnSize = 0;
    std::string layout;            // раскладка: размер APP1, смещения/длины IFD, смещение/размер MakerNote
    std::string mn;                // структура MakerNote (сигнатура, положение IFD, теги/типы)
};

struct Tiff {
    const uint8_t* b; size_t n; bool le;
    void need(size_t o, size_t k) const { if (o > n || k > n - o) throw std::out_of_range("tiff"); }
    uint16_t u16(size_t o) const {
        need(o, 2);
        return le ? uint16_t(b[o] | b[o + 1] << 8) : uint16_t(b[o] << 8 | b[o + 1]);
    }
    uint32_t u32(size_t o) const {
        need(o, 4);
        return le ? (uint32_t(b[o]) | uint32_t(b[o + 1]) << 8 | uint32_t(b[o + 2]) << 16 | uint32_t(b[o + 3]) << 24)
                  : (uint32_t(b[o]) << 24 | uint32_t(b[o + 1]) << 16 | uint32_t(b[o + 2]) << 8 | uint32_t(b[o + 3]));
    }
};

static int typeSize(unsigned t) {
    static const int s[13] = {1, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8};
    return t <= 12 ? s[t] : 1;
}

static std::string readStr(const Tiff& t, size_t off, uint32_t count) {
    std::string s;
    for (size_t i = 0; i < count && i < 128 && off + i < t.n && t.b[off + i]; ++i) s += char(t.b[off + i]);
    while (!s.empty() && s.back() == ' ') s.pop_back();
    return s;
}

// Структура MakerNote. Формат у каждого производителя свой, поэтому эвристика:
// ищем IFD либо во встроенном TIFF-заголовке (Nikon), либо прямо в первых 32 байтах
// (Canon — с 0, Sony/Panasonic — после текстовой сигнатуры и т.д.), в обоих порядках байтов.
// Смещения значений внутри MakerNote НЕ учитываются (их база зависит от производителя).
static std::string analyzeMakerNote(const Tiff& parent, size_t off, size_t size) {
    const uint8_t* b = parent.b + off;
    std::string sig;
    for (size_t k = 0; k < size && k < 12 && b[k] >= 32 && b[k] < 127; ++k) sig += char(b[k]);

    auto tryIfd = [&](const uint8_t* base, size_t len, size_t at, bool le) -> std::optional<std::string> {
        try {
            Tiff m{base, len, le};
            uint16_t cnt = m.u16(at);
            if (cnt == 0 || cnt > 1000 || at + 2 + size_t(cnt) * 12 > len) return std::nullopt;
            std::string s;
            for (uint16_t i = 0; i < cnt; ++i) {
                size_t e = at + 2 + size_t(i) * 12;
                uint16_t tag = m.u16(e), type = m.u16(e + 2);
                if (type < 1 || type > 12) return std::nullopt;
                char tok[48];
                if (type != 1 && type != 2 && type != 6 && type != 7)   // для числовых массивов длина — часть структуры
                    std::snprintf(tok, sizeof tok, "%04X:%u*%u;", unsigned(tag), unsigned(type), unsigned(m.u32(e + 4)));
                else
                    std::snprintf(tok, sizeof tok, "%04X:%u;", unsigned(tag), unsigned(type));
                s += tok;
            }
            return s;
        } catch (const std::exception&) { return std::nullopt; }
    };

    for (size_t p = 0; p + 8 <= size && p <= 32; ++p) {          // 1) встроенный TIFF-заголовок
        bool ii = b[p] == 'I' && b[p + 1] == 'I' && b[p + 2] == 42 && b[p + 3] == 0;
        bool mm = b[p] == 'M' && b[p + 1] == 'M' && b[p + 2] == 0 && b[p + 3] == 42;
        if (!ii && !mm) continue;
        Tiff m{b + p, size - p, ii};
        if (auto r = tryIfd(b + p, size - p, m.u32(4), ii))
            return "MN:" + sig + "|T" + std::to_string(p + m.u32(4)) + (ii ? "II|" : "MM|") + *r;
    }
    for (size_t at = 0; at <= 32 && at + 2 <= size; ++at)         // 2) IFD прямо в MakerNote
        for (bool le : {parent.le, !parent.le})
            if (auto r = tryIfd(b, size, at, le))
                return "MN:" + sig + "|D" + std::to_string(at) + (le ? "II|" : "MM|") + *r;
    return "MN:RAW:" + sig;                                       // IFD не найден — только сигнатура
}

static void walkIfd(const Tiff& t, size_t off, const std::string& name, Jpeg& j, std::set<size_t>& seen, int depth) {
    if (depth > 4 || !seen.insert(off).second) return;
    uint16_t cnt = t.u16(off);
    j.ifds.push_back({name, off, cnt});
    for (uint16_t i = 0; i < cnt; ++i) {
        size_t e = off + 2 + size_t(i) * 12;
        uint16_t tag = t.u16(e), type = t.u16(e + 2);
        uint32_t count = t.u32(e + 4);
        uint64_t sz = uint64_t(typeSize(type)) * count;
        size_t vo = sz <= 4 ? e + 8 : t.u32(e + 8);
        char tok[48];
        std::snprintf(tok, sizeof tok, "%s:%04X:%u;", name.c_str(), unsigned(tag), unsigned(type));
        j.exif += tok;                                   // порядок + идентификатор тега + тип; значения НЕ входят
        if (name == "IFD0") {
            if (tag == 0x010F) j.make = readStr(t, vo, count);
            if (tag == 0x0110) j.model = readStr(t, vo, count);
            if (tag == 0x0131) j.software = readStr(t, vo, count);
        }
        if (tag == 0x927C && type == 7) {                // MakerNote: печатный префикс-сигнатура ("SONY DSC ", "Nikon")
            std::string pre;
            for (size_t k = 0; k < std::min<uint64_t>(sz, 12) && vo + k < t.n; ++k) {
                uint8_t c = t.b[vo + k];
                if (c < 32 || c > 126) break;
                pre += char(c);
            }
            j.exif += "MN=" + pre + ";";
            if (!j.hasMn && vo <= t.n && sz <= t.n - vo) {
                j.hasMn = true;
                j.mnOff = vo;
                j.mnSize = size_t(sz);
                j.mn = analyzeMakerNote(t, vo, size_t(sz));
            }
        }
        if (name == "IFD1" && (tag == 0x0201 || tag == 0x0202)) {
            uint32_t v = type == 3 ? t.u16(e + 8) : t.u32(e + 8);
            (tag == 0x0201 ? j.thumbOff : j.thumbLen) = v;
        }
        if (tag == 0x8769) walkIfd(t, t.u32(e + 8), "EXIF", j, seen, depth + 1);
        else if (tag == 0x8825) walkIfd(t, t.u32(e + 8), "GPS", j, seen, depth + 1);
        else if (tag == 0xA005) walkIfd(t, t.u32(e + 8), "INTEROP", j, seen, depth + 1);
    }
    if (name == "IFD0") {
        uint32_t next = t.u32(off + 2 + size_t(cnt) * 12);
        if (next) walkIfd(t, next, "IFD1", j, seen, depth + 1);
    }
}

// Раскладка APP1. Размер эскиза переменный, поэтому всё, что лежит ПОСЛЕ него, нормализуем:
//  • эскиз стоит последним или за ним идут значащие данные → вычитаем длину эскиза (размер APP1 «без эскиза»);
//  • за эскизом ≥8 нулевых байт (фиксированный слот с добивкой) → слот постоянный, значения берём как есть.
static void buildLayout(Jpeg& j, const Tiff& t) {
    size_t shift = 0, thumbEnd = size_t(-1);
    if (j.thumbOff && j.thumbLen && uint64_t(j.thumbOff) + j.thumbLen <= t.n) {
        size_t end = size_t(j.thumbOff) + j.thumbLen;
        bool padded = t.n - end >= 8 && std::all_of(t.b + end, t.b + end + 8, [](uint8_t c) { return c == 0; });
        if (!padded) { shift = j.thumbLen; thumbEnd = end; }
    }
    auto norm = [&](size_t o) { return o >= thumbEnd ? o - shift : o; };
    std::string s = "A1=" + std::to_string(norm(t.n) + 6) + ";";          // +6 — «Exif\0\0»
    for (auto& r : j.ifds) s += r.name + "@" + std::to_string(norm(r.off)) + "#" + std::to_string(r.cnt) + ";";
    if (j.thumbOff) s += "TH@" + std::to_string(norm(j.thumbOff)) + ";";
    if (j.hasMn) s += "MN@" + std::to_string(norm(j.mnOff)) + "+" + std::to_string(j.mnSize) + ";";
    j.layout = s;
}

static void parseExif(const uint8_t* b, size_t n, size_t base, Jpeg& j) {
    try {
        if (n < 8) throw std::out_of_range("short");
        bool le;
        if (b[0] == 'I' && b[1] == 'I') le = true;
        else if (b[0] == 'M' && b[1] == 'M') le = false;
        else throw std::runtime_error("bad tiff");
        Tiff t{b, n, le};
        j.endian = le ? "II" : "MM";
        j.exif = j.endian + ";";
        j.tiffBase = base;
        std::set<size_t> seen;
        walkIfd(t, t.u32(4), "IFD0", j, seen, 0);
        buildLayout(j, t);
    } catch (const std::exception&) {
        j.exif += "!ERR";                                // битый EXIF — тоже признак
        j.layout = "!ERR";
    }
}

static Jpeg parseJpeg(const uint8_t* p, size_t n, bool wantExif) {
    if (n < 4 || p[0] != 0xFF || p[1] != 0xD8) throw ExtractError("not_jpeg", "не JPEG (нет маркера SOI)");
    static const uint8_t exifId[6] = {'E', 'x', 'i', 'f', 0, 0};
    Jpeg j;
    j.seg = "D8";
    size_t i = 2;
    bool eoi = false;
    while (i < n) {
        if (p[i] != 0xFF) { j.seg += " !SYNC"; break; }
        while (i < n && p[i] == 0xFF) ++i;               // fill bytes
        if (i >= n) break;
        uint8_t m = p[i++];
        if (m == 0xD9) { j.seg += " D9"; eoi = true; break; }
        if (m == 0x00 || m == 0x01 || (m >= 0xD0 && m <= 0xD7)) continue;
        if (i + 2 > n) break;
        size_t len = size_t(p[i]) << 8 | p[i + 1];
        if (len < 2 || i + len > n) { j.seg += " !TRUNC"; break; }
        const uint8_t* pl = p + i + 2;
        size_t pn = len - 2;
        char hx[8];
        std::snprintf(hx, sizeof hx, " %02X", unsigned(m));
        j.seg += hx;
        if (m >= 0xE0 && m <= 0xEF) {                    // APPn + идентификатор
            std::string id;
            for (size_t k = 0; k < pn && k < 20 && pl[k] >= 32 && pl[k] < 127; ++k) id += char(pl[k]);
            j.seg += ":" + id;
            if (m == 0xE1 && wantExif && j.exif.empty() && pn >= 14 && !std::memcmp(pl, exifId, 6))
                parseExif(pl + 6, pn - 6, size_t(pl - p) + 6, j);
        } else if (m == 0xDB) {
            j.dqt.insert(j.dqt.end(), pl, pl + pn);
            if (!j.quality && pn >= 65 && pl[0] == 0) {  // оценка IJG-качества по первой 8-бит таблице яркости
                unsigned sum = 0;
                for (int k = 1; k <= 64; ++k) sum += pl[k];
                double scale = 100.0 * sum / 3688.0, q = scale <= 100 ? (200 - scale) / 2 : 5000 / scale;
                j.quality = int(std::clamp(q + 0.5, 1.0, 100.0));
            }
        } else if (m == 0xC4) {
            j.dht.insert(j.dht.end(), pl, pl + pn);
        } else if (m == 0xDD && pn >= 2) {
            j.restart = pl[0] << 8 | pl[1];
        } else if (m >= 0xC0 && m <= 0xCF && m != 0xC4 && m != 0xC8 && m != 0xCC && pn >= 6 && !j.w) {
            j.sof = m; j.h = pl[1] << 8 | pl[2]; j.w = pl[3] << 8 | pl[4];
            for (size_t c = 0; c < pl[5] && 6 + 3 * c + 2 < pn + 1; ++c) {
                char s[4];
                std::snprintf(s, sizeof s, "%X%X", pl[6 + 3 * c + 1] >> 4, pl[6 + 3 * c + 1] & 15);
                j.sampling += (c ? "/"s : ""s) + s;
            }
        }
        i += len;
        if (m == 0xDA)                                   // пропуск энтропийно-кодированных данных
            while (i + 1 < n && !(p[i] == 0xFF && p[i + 1] != 0x00 && !(p[i + 1] >= 0xD0 && p[i + 1] <= 0xD7))) ++i;
    }
    if (!eoi) j.seg += " !NOEOI";
    else if (i < n) j.seg += " +TRAIL";                  // данные после EOI (MPF, трейлеры Samsung и т.п.)
    return j;
}

// ───────────────────────────── Отпечаток ─────────────────────────────
static constexpr int kN = 8;                             // число хэшируемых параметров
static const char* const kJsonKeys[kN] = {"dqt", "dht", "dqt_thumbnail", "dht_thumbnail", "exif", "segments",
                                          "exif_layout", "makernote"};

struct Param { Bytes data; std::string hash; };
struct Fp {
    Jpeg main, thumb;
    bool hasThumb = false;
    Bytes thumbData;                                     // байты эскиза (для информативного сравнения)
    std::array<Param, kN> p;
};

static Bytes txt(const std::string& s) { return Bytes(s.begin(), s.end()); }
static Param mk(Bytes d) { Param r; r.hash = sha256(d); r.data = std::move(d); return r; }

static Bytes readFile(const fs::path& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw ExtractError("io_error", "не удалось открыть " + path.string());
    return Bytes(std::istreambuf_iterator<char>(f), {});
}

static Fp makeFp(const Bytes& d) {
    Fp fp;
    fp.main = parseJpeg(d.data(), d.size(), true);
    const Jpeg& m = fp.main;
    if (m.thumbLen && size_t(m.tiffBase) + m.thumbOff + m.thumbLen <= d.size()) {
        try {
            fp.thumb = parseJpeg(d.data() + m.tiffBase + m.thumbOff, m.thumbLen, false);
            fp.hasThumb = true;
            fp.thumbData.assign(d.begin() + m.tiffBase + m.thumbOff, d.begin() + m.tiffBase + m.thumbOff + m.thumbLen);
        } catch (const std::exception&) {}
    }
    fp.p = {mk(m.dqt), mk(m.dht), mk(fp.thumb.dqt), mk(fp.thumb.dht), mk(txt(m.exif)), mk(txt(m.seg)),
            mk(txt(m.layout)), mk(txt(m.mn))};
    return fp;
}

// ── Информативное сравнение эскиза с изображением (НЕ участвует в вердикте и не пишется в БД) ──
// Оба изображения в градациях серого; основное сжимается до размера эскиза усреднением по площади;
// метрика — корреляция Пирсона по яркости, отрицательные значения → 0. Результат в процентах.
struct Gray { int w = 0, h = 0; std::vector<float> px; };

static std::optional<Gray> decodeGray(const Bytes& d) {
    int w = 0, h = 0, c = 0;
    unsigned char* p = stbi_load_from_memory(d.data(), int(d.size()), &w, &h, &c, 1);
    if (!p) return std::nullopt;
    Gray g{w, h, std::vector<float>(p, p + size_t(w) * h)};
    stbi_image_free(p);
    return g;
}
static Gray resizeArea(const Gray& s, int tw, int th) {
    Gray r{tw, th, std::vector<float>(size_t(tw) * th)};
    for (int y = 0; y < th; ++y) {
        int64_t y0 = int64_t(y) * s.h / th, y1 = std::max<int64_t>(y0 + 1, int64_t(y + 1) * s.h / th);
        for (int x = 0; x < tw; ++x) {
            int64_t x0 = int64_t(x) * s.w / tw, x1 = std::max<int64_t>(x0 + 1, int64_t(x + 1) * s.w / tw);
            double sum = 0;
            for (int64_t yy = y0; yy < y1; ++yy)
                for (int64_t xx = x0; xx < x1; ++xx) sum += s.px[size_t(yy * s.w + xx)];
            r.px[size_t(y) * tw + x] = float(sum / double((y1 - y0) * (x1 - x0)));
        }
    }
    return r;
}
static Gray rotate90(const Gray& s, bool cw) {
    Gray r{s.h, s.w, std::vector<float>(s.px.size())};
    for (int y = 0; y < s.h; ++y)
        for (int x = 0; x < s.w; ++x) {
            int nx = cw ? s.h - 1 - y : y, ny = cw ? x : s.w - 1 - x;
            r.px[size_t(ny) * r.w + nx] = s.px[size_t(y) * s.w + x];
        }
    return r;
}
static double correlationPct(const Gray& a, const Gray& b) {
    double ma = 0, mb = 0;
    size_t n = a.px.size();
    for (size_t i = 0; i < n; ++i) { ma += a.px[i]; mb += b.px[i]; }
    ma /= double(n); mb /= double(n);
    double sab = 0, saa = 0, sbb = 0;
    for (size_t i = 0; i < n; ++i) {
        double da = a.px[i] - ma, db = b.px[i] - mb;
        sab += da * db; saa += da * da; sbb += db * db;
    }
    if (saa < 1e-9 || sbb < 1e-9) return (saa < 1e-9 && sbb < 1e-9 && std::abs(ma - mb) < 2.0) ? 100.0 : 0.0;
    return std::max(0.0, sab / std::sqrt(saa * sbb)) * 100.0;
}

struct ThumbSim {
    bool present = false, decoded = false, aspectDiffers = false, orientationMismatch = false;
    double pct = 0;
};
static ThumbSim thumbSimilarity(const Bytes& file, const Fp& fp) {
    ThumbSim r;
    r.present = fp.hasThumb && !fp.thumbData.empty();
    if (!r.present) return r;
    auto mainImg = decodeGray(file);
    auto thumbImg = decodeGray(fp.thumbData);
    if (!mainImg || !thumbImg) return r;
    r.decoded = true;
    std::vector<Gray> cands;
    bool mainLandscape = mainImg->w >= mainImg->h, thumbLandscape = thumbImg->w >= thumbImg->h;
    bool square = mainImg->w == mainImg->h || thumbImg->w == thumbImg->h;
    if (square || mainLandscape == thumbLandscape) cands.push_back(*thumbImg);
    else { cands.push_back(rotate90(*thumbImg, true)); cands.push_back(rotate90(*thumbImg, false)); }
    r.orientationMismatch = cands.size() == 2;                    // эскиз повёрнут относительно основного
    for (auto& c : cands) {
        double a1 = double(c.w) / c.h, a2 = double(mainImg->w) / mainImg->h;
        r.aspectDiffers = std::abs(a1 - a2) / a2 > 0.05;
        r.pct = std::max(r.pct, correlationPct(resizeArea(*mainImg, c.w, c.h), c));
    }
    return r;
}

// ───────────────────────────── JSON ─────────────────────────────
// Минимальный потоковый писатель: накапливает результат в памяти, чтобы при фатальной ошибке
// не выдать оборванный документ. Невалидный UTF-8 (старые EXIF-строки в cp1251 и т.п.) → U+FFFD.
class JsonOut {
    std::string s_;
    bool pretty_;
    int depth_ = 0;
    bool afterKey_ = false;
    std::vector<bool> first_;
    void nl() { if (pretty_) { s_ += '\n'; s_.append(size_t(depth_) * 2, ' '); } }
    void sep() {
        if (afterKey_) { afterKey_ = false; return; }
        if (!first_.empty()) { if (!first_.back()) s_ += ','; first_.back() = false; nl(); }
    }
    void str(const std::string& v) {
        s_ += '"';
        for (size_t i = 0; i < v.size();) {
            unsigned char c = (unsigned char)v[i];
            if (c == '"' || c == '\\') { s_ += '\\'; s_ += char(c); ++i; }
            else if (c == '\n') { s_ += "\\n"; ++i; }
            else if (c == '\r') { s_ += "\\r"; ++i; }
            else if (c == '\t') { s_ += "\\t"; ++i; }
            else if (c < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", unsigned(c)); s_ += b; ++i; }
            else if (c < 0x80) { s_ += char(c); ++i; }
            else {
                size_t len = (c >= 0xC2 && c <= 0xDF) ? 2 : (c >= 0xE0 && c <= 0xEF) ? 3 : (c >= 0xF0 && c <= 0xF4) ? 4 : 0;
                bool ok = len && i + len <= v.size();
                for (size_t k = 1; ok && k < len; ++k) ok = (static_cast<unsigned char>(v[i + k]) & 0xC0) == 0x80;
                if (ok) { s_.append(v, i, len); i += len; } else { s_ += "\\ufffd"; ++i; }
            }
        }
        s_ += '"';
    }
public:
    explicit JsonOut(bool pretty) : pretty_(pretty) {}
    const std::string& str() const { return s_; }
    JsonOut& begin(char c) { sep(); s_ += c; first_.push_back(true); ++depth_; return *this; }
    JsonOut& end(char c) {
        bool empty = first_.back();
        first_.pop_back(); --depth_;
        if (!empty) nl();
        s_ += c;
        return *this;
    }
    JsonOut& key(const std::string& k) { sep(); str(k); s_ += pretty_ ? ": " : ":"; afterKey_ = true; return *this; }
    JsonOut& val(const std::string& v) { sep(); str(v); return *this; }
    JsonOut& val(const char* v) { return val(std::string(v)); }
    JsonOut& val(bool v) { sep(); s_ += v ? "true" : "false"; return *this; }
    template <std::integral T> requires(!std::same_as<T, bool>)
    JsonOut& val(T v) { sep(); s_ += std::to_string(v); return *this; }
    JsonOut& num(double v, const char* fmt = "%.1f") { sep(); char b[32]; std::snprintf(b, sizeof b, fmt, v); s_ += b; return *this; }
    JsonOut& nul() { sep(); s_ += "null"; return *this; }
    template <class T> JsonOut& field(const std::string& k, const T& v) { key(k); return val(v); }
    JsonOut& fieldOrNull(const std::string& k, const std::string& v) { key(k); return v.empty() ? nul() : val(v); }
    JsonOut& fieldOrNull(const std::string& k, int v) { key(k); return v ? val(v) : nul(); }
};

// ───────────────────────────── Base64 (для --with raw) ─────────────────────────────
static std::string base64(const Bytes& d) {
    static const char* t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string o;
    size_t i = 0;
    for (; i + 2 < d.size(); i += 3) {
        uint32_t v = uint32_t(d[i]) << 16 | uint32_t(d[i + 1]) << 8 | d[i + 2];
        o += t[v >> 18]; o += t[(v >> 12) & 63]; o += t[(v >> 6) & 63]; o += t[v & 63];
    }
    if (i + 1 == d.size()) {
        uint32_t v = uint32_t(d[i]) << 16;
        o += t[v >> 18]; o += t[(v >> 12) & 63]; o += "==";
    } else if (i + 2 == d.size()) {
        uint32_t v = uint32_t(d[i]) << 16 | uint32_t(d[i + 1]) << 8;
        o += t[v >> 18]; o += t[(v >> 12) & 63]; o += t[(v >> 6) & 63]; o += '=';
    }
    return o;
}

static std::string nowIso() {
    std::time_t t = std::time(nullptr);
    char b[32];
    std::strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%SZ", std::gmtime(&t));
    return b;
}

// ───────────────────────────── Запись об отпечатке ─────────────────────────────
static constexpr const char* kFormat = "jpegfp.extract/2";   // форма JSON
static constexpr const char* kSpec = "jpegfp-fp/1";          // правила извлечения/нормализации: от них зависят хэши
static constexpr const char* kToolVersion = "2.0.0";

struct Opts {
    bool recursive = false, pretty = false, thumbSim = false, raw = false, noTimestamp = false;
    std::vector<std::string> paths;
};

// Статус параметра: ok | absent | partial (разбор прерван) | heuristic (результат эвристики с запасным вариантом).
// Хэш присутствует всегда (для absent — хэш пустого значения), чтобы по нему можно было соединять записи.
static const char* paramStatus(const Fp& fp, int k) {
    const Jpeg& m = fp.main;
    switch (k) {
        case 0: return m.dqt.empty() ? "absent" : "ok";
        case 1: return m.dht.empty() ? "absent" : "ok";
        case 2: return !fp.hasThumb || fp.thumb.dqt.empty() ? "absent" : "ok";
        case 3: return !fp.hasThumb || fp.thumb.dht.empty() ? "absent" : "ok";
        case 4: return m.exif.empty() ? "absent" : m.exif.find("!ERR") != std::string::npos ? "partial" : "ok";
        case 5: return "ok";
        case 6: return m.layout.empty() ? "absent" : m.layout == "!ERR" ? "partial" : "ok";
        default: return !m.hasMn ? "absent" : m.mn.rfind("MN:RAW", 0) == 0 ? "heuristic" : "ok";
    }
}

// Дайджест отпечатка: SHA-256 от строки "<spec>\n" + "<ключ>:<хэш>\n"... [+ "dim:WxHxTWxTH\n"].
static std::string digestOf(const Fp& fp, bool withDims) {
    std::string s = std::string(kSpec) + "\n";
    for (int k = 0; k < kN; ++k) s += std::string(kJsonKeys[k]) + ":" + fp.p[k].hash + "\n";
    if (withDims) {
        int tw = fp.hasThumb ? fp.thumb.w : 0, th = fp.hasThumb ? fp.thumb.h : 0;
        s += "dim:" + std::to_string(fp.main.w) + "x" + std::to_string(fp.main.h) + "x" + std::to_string(tw) + "x" + std::to_string(th) + "\n";
    }
    return sha256(txt(s));
}

static bool isProgressive(int sof) { return sof == 0xC2 || sof == 0xC6 || sof == 0xCA || sof == 0xCE; }

static std::string buildRecord(const fs::path& path, const Opts& o, bool& hadError) {
    Bytes data;
    Fp fp;
    bool haveData = false;
    std::optional<ExtractError> err;
    try {
        data = readFile(path);
        haveData = true;
        fp = makeFp(data);
    } catch (const ExtractError& e) { err = e; }
    catch (const std::exception& e) { err = ExtractError("parse_error", e.what()); }

    JsonOut j(o.pretty);
    j.begin('{');
    j.field("format", kFormat).field("spec", kSpec).field("hash_alg", "sha256");
    if (!o.noTimestamp) j.field("extracted_at", nowIso());
    j.key("file").begin('{').field("path", path.string());
    j.key("sha256"); if (haveData) j.val(sha256(data)); else j.nul();
    j.key("size_bytes"); if (haveData) j.val(data.size()); else j.nul();
    j.end('}');
    if (err) {
        hadError = true;
        j.field("status", "error");
        j.key("error").begin('{').field("code", err->code).field("message", err->what()).end('}');
        j.end('}');
        return j.str();
    }
    j.field("status", "ok");
    const Jpeg& m = fp.main;
    int tw = fp.hasThumb ? fp.thumb.w : 0, th = fp.hasThumb ? fp.thumb.h : 0;

    j.key("claimed").begin('{');
    j.fieldOrNull("make", m.make).fieldOrNull("model", m.model).fieldOrNull("software", m.software);
    j.end('}');

    // Всё, что внутри fingerprint, зависит только от структуры файла (ни путей, ни времени).
    j.key("fingerprint").begin('{');
    j.key("digest").begin('{').field("full", digestOf(fp, true)).field("params", digestOf(fp, false)).end('}');
    j.key("dimensions").begin('{');
    j.fieldOrNull("width", m.w).fieldOrNull("height", m.h).fieldOrNull("thumb_width", tw).fieldOrNull("thumb_height", th);
    j.end('}');
    j.key("params").begin('{');
    for (int k = 0; k < kN; ++k) {
        j.key(kJsonKeys[k]).begin('{');
        j.field("status", paramStatus(fp, k)).field("hash", fp.p[k].hash).field("size_bytes", fp.p[k].data.size());
        if (k >= 4 && !fp.p[k].data.empty()) j.field("canonical", std::string(fp.p[k].data.begin(), fp.p[k].data.end()));
        if (o.raw && k < 4 && !fp.p[k].data.empty()) j.field("data_base64", base64(fp.p[k].data));
        j.end('}');
    }
    j.end('}');
    j.end('}');

    // Справочные атрибуты: следуют из хэшей/файла, для идентификации не нужны.
    j.key("descriptors").begin('{');
    if (m.sof) { char b[16]; std::snprintf(b, sizeof b, "FF%02X", unsigned(m.sof) & 0xFFu); j.field("sof_marker", b); }
    else j.key("sof_marker").nul();
    j.field("progressive", isProgressive(m.sof));
    j.fieldOrNull("chroma_sampling", m.sampling);
    j.field("restart_interval", m.restart);
    j.fieldOrNull("quality_estimate", m.quality);
    j.fieldOrNull("exif_byte_order", m.endian);
    j.end('}');

    j.key("diagnostics").begin('{');
    j.key("structure_flags").begin('[');                       // !SYNC, !TRUNC, !NOEOI, +TRAIL
    for (size_t p = 0; p < m.seg.size();) {
        size_t e = m.seg.find(' ', p);
        if (e == std::string::npos) e = m.seg.size();
        if (e > p && (m.seg[p] == '!' || m.seg[p] == '+')) j.val(m.seg.substr(p, e - p));
        p = e + 1;
    }
    j.end(']');
    j.key("warnings").begin('[');
    if (m.exif.find("!ERR") != std::string::npos) j.val("exif_parse_error");
    if (m.hasMn && m.mn.rfind("MN:RAW", 0) == 0) j.val("makernote_ifd_not_found");
    if (m.thumbLen && !fp.hasThumb) j.val("thumbnail_invalid");
    j.end(']');
    j.end('}');

    if (o.thumbSim) {                                          // дорого: полное декодирование основного изображения
        ThumbSim ts = thumbSimilarity(data, fp);
        j.key("analysis").begin('{');
        j.key("thumbnail").begin('{');
        j.field("present", ts.present).field("decoded", ts.decoded);
        j.key("similarity_percent"); if (ts.decoded) j.num(ts.pct); else j.nul();
        j.key("aspect_differs"); if (ts.decoded) j.val(ts.aspectDiffers); else j.nul();
        j.key("orientation_mismatch"); if (ts.decoded) j.val(ts.orientationMismatch); else j.nul();
        j.field("method", "gray-pearson-correlation");
        j.end('}');
        j.end('}');
    }
    j.end('}');
    return j.str();
}

static std::vector<fs::path> gatherFiles(const Opts& o) {
    std::vector<fs::path> r;
    auto isJpeg = [](const fs::path& p) {
        std::string e = p.extension().string();
        for (auto& c : e) c = char(std::tolower((unsigned char)c));
        return e == ".jpg" || e == ".jpeg" || e == ".jpe";
    };
    for (auto& s : o.paths) {
        fs::path p(s);
        if (fs::is_directory(p)) {
            if (o.recursive) { for (auto& e : fs::recursive_directory_iterator(p)) if (e.is_regular_file() && isJpeg(e.path())) r.push_back(e.path()); }
            else { for (auto& e : fs::directory_iterator(p)) if (e.is_regular_file() && isJpeg(e.path())) r.push_back(e.path()); }
        } else r.push_back(p);
    }
    std::sort(r.begin(), r.end());
    return r;
}

static void usage() {
    std::cerr <<
        "jpegfp [-r] [--pretty] [--with thumb-sim,raw] [--no-timestamp] PATH...\n"
        "  Выход: NDJSON в stdout — одна запись (jpegfp.extract/2) на файл; --pretty разворачивает в многострочный вид.\n"
        "  -r              рекурсивный обход каталогов\n"
        "  --with LIST     thumb-sim — сходство эскиза с изображением (дорого); raw — DQT/DHT в base64\n"
        "  --no-timestamp  не писать extracted_at (детерминированный вывод для тестов)\n"
        "  --version       версия утилиты и спецификации отпечатка\n"
        "Код возврата: 0 — всё в порядке, 1 — есть ошибки по отдельным файлам, 2 — неверный вызов.\n";
}

int main(int argc, char** argv) {
    Opts o;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "-r") o.recursive = true;
        else if (a == "--pretty") o.pretty = true;
        else if (a == "--no-timestamp") o.noTimestamp = true;
        else if (a == "--version") { std::cout << "jpegfp " << kToolVersion << " (format " << kFormat << ", spec " << kSpec << ")\n"; return 0; }
        else if (a == "-h" || a == "--help") { usage(); return 0; }
        else if (a == "--with") {
            if (i + 1 >= argc) { usage(); return 2; }
            std::string list = argv[++i];
            for (size_t p = 0; p <= list.size();) {
                size_t e = list.find(',', p);
                if (e == std::string::npos) e = list.size();
                std::string item = list.substr(p, e - p);
                if (item == "thumb-sim") o.thumbSim = true;
                else if (item == "raw") o.raw = true;
                else if (!item.empty()) { std::cerr << "неизвестное значение --with: " << item << "\n"; return 2; }
                p = e + 1;
            }
        }
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "неизвестный параметр: " << a << "\n"; usage(); return 2; }
        else o.paths.push_back(a);
    }
    if (o.paths.empty()) { usage(); return 2; }
    int rc = 0;
    try {
        bool hadError = false;
        for (auto& f : gatherFiles(o)) std::cout << buildRecord(f, o, hadError) << "\n";
        if (hadError) rc = 1;
    } catch (const std::exception& e) {
        std::cerr << "ошибка: " << e.what() << "\n";
        return 2;
    }
    return rc;
}
