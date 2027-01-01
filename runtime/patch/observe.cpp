// SABLE: see observe.hpp. GPL-3.0.
//
// It only reads. Names and numbers are taken before the service runs, since the program may change its memory meanwhile; what the
// service returns is taken after. An address without memory reads as zeros (pass_over in trap.cpp), and is not held against the program.
#include "observe.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>

#include "cpu.hpp"
#include "file.hpp"
#include "object.hpp"
#include "vm.hpp"

namespace pn {
namespace {

enum class What : u8 {
    Unknown, None, CreateFile, OpenFile, ReadFile, WriteFile, SetFile, DeleteFile, CreateKey, OpenKey, SetValue, QueryValue, DeleteValue,
    DeleteKey, CreateProcess, EndProcess, Ioctl
};

What what_of(u32 ssn, const char* name) {
    static std::array<std::atomic<What>, 0x1000> known{};
    What w = known[ssn & 0xFFF].load(std::memory_order_relaxed);
    if (w != What::Unknown) return w;
    static constexpr std::pair<std::string_view, What> kNames[] = {
        {"NtCreateFile", What::CreateFile}, {"NtOpenFile", What::OpenFile}, {"NtReadFile", What::ReadFile}, {"NtWriteFile", What::WriteFile},
        {"NtSetInformationFile", What::SetFile}, {"NtDeleteFile", What::DeleteFile}, {"NtCreateKey", What::CreateKey},
        {"NtOpenKey", What::OpenKey}, {"NtOpenKeyEx", What::OpenKey}, {"NtSetValueKey", What::SetValue},
        {"NtQueryValueKey", What::QueryValue}, {"NtDeleteValueKey", What::DeleteValue}, {"NtDeleteKey", What::DeleteKey},
        {"NtCreateUserProcess", What::CreateProcess}, {"NtTerminateProcess", What::EndProcess}, {"NtDeviceIoControlFile", What::Ioctl}};
    w = What::None;
    for (auto& [n, k] : kNames)
        if (name && n == name) w = k;
    known[ssn & 0xFFF].store(w, std::memory_order_relaxed);
    return w;
}

constexpr u32 kPreview = 64;
constexpr size_t kText = 1024;

u64 now() {
    timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return static_cast<u64>(t.tv_sec) * 1000000000ull + static_cast<u64>(t.tv_nsec);
}

std::string bytes(u64 at, u64 size) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    if (!at) return out;
    for (u64 i = 0; i < std::min<u64>(size, kPreview); ++i) {
        const u8 b = gp<u8>(at)[i];
        out += kHex[b >> 4], out += kHex[b & 15];
    }
    return out;
}

std::string hex(u64 v) {
    char text[24];
    std::snprintf(text, sizeof text, "0x%llx", (unsigned long long)v);
    return text;
}

// A file of its own: the log also has lines with text that the program chose.
int output() {
    static const int fd = [] {
        const char* path = std::getenv("SABLE_OBSERVE");
        const int f = path ? ::open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600) : -1;
        if (f < 0) return -1;
        const int high = ::fcntl(f, F_DUPFD_CLOEXEC, 400);
        if (high < 0) return f;
        ::close(f);
        return high;
    }();
    return fd;
}

// What the program leaves in its own memory: the pages that it can write to and that are not empty, of its own image and of what it
// allocated. Only as it ends, only of itself, and only so much. An entry without a size is the last one; its flag says whether that is all.
struct Piece {
    u64 address, allocation, at;
    u32 size, protect, type, whole;
};
static_assert(sizeof(Piece) == 40);

void keep_memory() {
    static std::atomic<bool> begun{false};
    const char* to = std::getenv("SABLE_MEMORY");
    if (!to || begun.exchange(true)) return;
    const u32 pid = static_cast<u32>(process().pid);
    const int f = ::open((std::string(to) + "." + std::to_string(pid)).c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (f < 0) return;
    constexpr u32 kPage = 4096, kMost = 2u << 20, kPieceMost = 256u << 10;
    const u32 head[4] = {0x4C424153, 0x4D454D45, 1, pid};  // "SABLEMEM", version
    bool good = ::write(f, head, sizeof head) == sizeof head, whole = true;
    std::string body;
    Piece p{};
    u32 total = 0;
    auto flush = [&] {
        if (body.empty()) return;
        p.size = static_cast<u32>(body.size());
        good = good && ::write(f, &p, sizeof p) == sizeof p && ::write(f, body.data(), body.size()) == static_cast<ssize_t>(body.size());
        body.clear();
    };
    auto& as = AddressSpace::get();
    MemInfo m;
    u64 a = 0x10000;
    for (int pass = 0; pass < 2; ++pass)  // its image first
        for (a = 0x10000; a < as.limit() && as.query(a, m) && m.RegionSize; a = m.BaseAddress + m.RegionSize) {
            if (m.State != 0x1000 || m.Protect & 0x100 || !(m.Protect & 0xCC)) continue;  // committed, no guard, can be written to
            if (m.Type == 0x1000000) {
                auto s = as.section_at(a);
                if (pass || !s || s->nt_path != process().image_path) continue;
            } else if (m.Type != 0x20000 || !pass) continue;
            for (u64 at = m.BaseAddress; at < m.BaseAddress + m.RegionSize; at += kPage) {
                char page[kPage];
                const iovec mine{page, kPage}, there{reinterpret_cast<void*>(at), kPage};
                const bool some = process_vm_readv(getpid(), &mine, 1, &there, 1, 0) == kPage &&
                                  std::any_of(page, page + kPage, [](char c) { return c != 0; });
                if (!some || body.size() >= kPieceMost) flush();
                if (!some) continue;
                if (total >= kMost) { whole = false; break; }
                if (body.empty()) p = {at, m.AllocationBase, now(), 0, m.Protect, m.Type, 0};
                body.append(page, kPage), total += kPage;
            }
            flush();
            if (!whole) break;
        }
    p = {0, 0, now(), 0, 0, 0, whole && good};
    [[maybe_unused]] const ssize_t n = ::write(f, &p, sizeof p);
    ::close(f);
}

// A SOCKADDR of Windows: its families are 2 and 23, the rest is as everywhere.
std::string address(u64 at, u32 room) {
    char text[INET6_ADDRSTRLEN] = "";
    if (!at || room < 16) return {};
    const u16 family = *gp<u16>(at), port = ntohs(*gp<u16>(at + 2));
    if (family == 2) {
        inet_ntop(AF_INET, gp<void>(at + 4), text, sizeof text);
        return std::string(text) + ":" + std::to_string(port);
    }
    if (family == 23 && room >= 28) {
        inet_ntop(AF_INET6, gp<void>(at + 8), text, sizeof text);
        return "[" + std::string(text) + "]:" + std::to_string(port);
    }
    return {};
}

}  // namespace

struct Observed {
    What what = What::None;
    const char* name = nullptr;
    u64 began = 0, iosb = 0, data = 0, out = 0, length = 0;
    u32 op = 0, kind = 0;
    bool written = false, unreadable = false;
    std::string fields;

    void number(const char* key, u64 v) { fields += std::string(",\"") + key + "\":" + std::to_string(v); }
    void text(const char* key, const std::string& v) {
        fields += std::string(",\"") + key + "\":\"";
        char b[8];
        for (const char ch : v) {
            if (ch == '"' || ch == '\\') fields += '\\', fields += ch;
            else if (static_cast<u8>(ch) < 0x20) std::snprintf(b, sizeof b, "\\u%04x", ch), fields += b;
            else fields += ch;
        }
        fields += '"';
    }
    void wide(const char* key, std::u16string v) {
        if (v.size() > kText) v.resize(kText), number("cut", 1);
        text(key, narrow(v));
    }
    void path(u64 attributes) {
        std::u16string p;
        if (attributes && nt_success(object_path(attributes, p))) wide("path", p);
    }
    bool key(u64 handle) {
        auto o = handles().get(handle);
        if (!o || o->type != ObjType::Key) return false;
        wide("path", o->name);
        return true;
    }
    void write(u32 status, bool returned) {
        static std::atomic<u64> sequence{0};
        char head[200];
        std::snprintf(head, sizeof head, "{\"n\":%llu,\"t\":%llu,\"p\":%llu,\"h\":%llu,\"c\":\"%s\"",
                      (unsigned long long)sequence.fetch_add(1), (unsigned long long)began, (unsigned long long)process().pid,
                      (unsigned long long)(t_self ? t_self->tid : 0), name);
        std::string line = head;
        if (returned) std::snprintf(head, sizeof head, ",\"s\":\"%08x\"", status), line += head;
        line += fields;
        if (unreadable) line += ",\"unreadable\":1";
        line += "}\n";
        // At once, so that the lines of several processes do not mix.
        [[maybe_unused]] const ssize_t n = ::write(output(), line.data(), line.size());
        written = true;
    }
};

Observation::Observation(u32 ssn, const char* name, Call& c) : c_(c) {
    if (output() < 0 || (ssn & 0x1000) || !c.th) return;
    static std::once_flag first;  // each program has a host process of its own
    std::call_once(first, [] {
        Observed start;
        start.name = "ProcessStart", start.began = now();
        start.wide("path", process().image_path);
        start.wide("command", process().command_line);
        start.write(0, false);
    });
    const What what = what_of(ssn, name);
    if (what == What::None) return;
    const u32 bad_before = std::exchange(c.th->bad_pointer, 0);
    auto o = std::make_unique<Observed>();
    o->what = what, o->name = name, o->began = now();
    bool keep = true;
    switch (what) {
        case What::CreateFile:
        case What::OpenFile:
            o->path(c.arg(2));
            o->number("access", c.arg32(1));
            if (what == What::CreateFile) o->number("disposition", c.arg32(7));
            o->number("options", c.arg32(what == What::CreateFile ? 8 : 5));
            o->iosb = c.arg(3);
            break;
        case What::ReadFile:
        case What::WriteFile: {
            auto f = handles().get(c.arg(0));
            keep = f && f->type == ObjType::File;
            if (!keep) break;
            auto& file = static_cast<File&>(*f);
            o->iosb = c.arg(4), o->data = c.arg(5), o->length = c.arg32(6);
            if (file.dev == Device::Afd) o->number("socket", c.arg(0));
            else if (file.dev == Device::Disk && !file.nt_path.empty()) o->wide("path", file.nt_path);
            else keep = false;  // the console, pipes and drivers: what goes there is not about files
            o->number("size", o->length);
            if (what == What::WriteFile) o->text("data", bytes(o->data, o->length));
            break;
        }
        case What::SetFile: {
            auto f = handles().get(c.arg(0));
            const u32 cls = c.arg32(4);
            const u64 in = c.arg(2);
            keep = f && f->type == ObjType::File && static_cast<File&>(*f).dev == Device::Disk && in;
            if (!keep) break;
            o->wide("path", static_cast<File&>(*f).nt_path);
            if (cls == 13) o->number("delete", *gp<u8>(in) != 0);
            else if (cls == 64) o->number("delete", *gp<u32>(in) & 1);
            else if (cls == 19 || cls == 20) o->number("end", *gp<u64>(in));
            else if (cls == 10 || cls == 65) o->wide("target", std::u16string(gp<char16_t>(in + 20), std::min<size_t>(*gp<u32>(in + 16) / 2, kText)));
            else keep = false;
            break;
        }
        case What::DeleteFile: o->path(c.arg(0)); break;
        case What::CreateKey:
            o->path(c.arg(2));
            o->out = c.arg(6);
            break;
        case What::OpenKey: o->path(c.arg(2)); break;
        case What::SetValue:
            keep = o->key(c.arg(0));
            o->wide("value", read_ustr(c.arg(1)));
            o->number("type", c.arg32(3));
            o->number("size", c.arg32(5));
            o->text("data", bytes(c.arg(4), c.arg32(5)));
            break;
        case What::QueryValue:
            keep = o->key(c.arg(0));
            o->wide("value", read_ustr(c.arg(1)));
            o->kind = c.arg32(2), o->data = c.arg(3);
            break;
        case What::DeleteValue:
            keep = o->key(c.arg(0));
            o->wide("value", read_ustr(c.arg(1)));
            break;
        case What::DeleteKey: keep = o->key(c.arg(0)); break;
        case What::CreateProcess: {
            const u64 list = c.arg(10), parameters = c.arg(8);
            const u64 total = list ? std::min<u64>(*gp<u64>(list), 0x1000) : 0;
            for (u64 a = list + 8; a + 32 <= list + total; a += 32) {
                const u64 which = *gp<u64>(a) & 0xFFFF, size = *gp<u64>(a + 8), value = *gp<u64>(a + 16);
                if (which == 5 && value) o->wide("path", std::u16string(gp<char16_t>(value), std::min<size_t>(size / 2, kText)));
                if (which == 3 && size >= 16) o->out = value;
            }
            if (parameters) {  // RTL_USER_PROCESS_PARAMETERS: CommandLine, whose address is an offset until the block is normalized
                const auto& u = *gp<UnicodeString>(parameters + 0x70);
                const u64 at = (*gp<u32>(parameters + 8) & 1 ? 0 : parameters) + u.Buffer;
                if (u.Buffer && u.Length) o->wide("command", std::u16string(gp<char16_t>(at), std::min<size_t>(u.Length / 2, kText)));
            }
            break;
        }
        case What::EndProcess:
            keep = c.arg(0) != 0;  // 0 only ends the other threads
            o->number("self", c.arg(0) == ~0ull);
            o->number("code", c.arg32(1));
            if (keep && c.arg(0) == ~0ull) keep_memory(), o->write(0, false);  // it does not come back
            break;
        case What::Ioctl: {
            auto f = handles().get(c.arg(0));
            const u32 code = c.arg32(5), size = c.arg32(7);
            const u64 in = c.arg(6);
            o->op = code >> 2 & 0x3FF;
            keep = f && f->type == ObjType::File && static_cast<File&>(*f).dev == Device::Afd && code >> 12 == 0x12 && in &&
                   (o->op <= 1 || (o->op >= 5 && o->op <= 8) || o->op == 49);
            if (!keep) break;
            o->iosb = c.arg(4);
            u64 socket = c.arg(0);
            if (o->op == 1 && size >= 24 && *gp<u64>(in + 16)) socket = *gp<u64>(in + 16);  // asked through the helper device
            o->number("socket", socket);
            o->number("op", o->op);
            if (o->op == 0 && size > 4) o->text("address", address(in + 4, size - 4));
            if (o->op == 1 && size > 24) o->text("address", address(in + 24, size - 24));
            if (o->op == 49 && size > 4) o->text("address", address(in + 4, size - 4));
            if (o->op >= 5 && o->op <= 8 && size >= 16) {  // {WSABUF*, count, ...}, a WSABUF is {ULONG length; char*}
                const u64 buffers = *gp<u64>(in);
                const u32 count = std::min<u32>(*gp<u32>(in + 8), 64);
                for (u32 i = 0; buffers && i < count; ++i) o->length += *gp<u32>(buffers + i * 16);
                if (buffers && count) o->data = *gp<u64>(buffers + 8), o->kind = *gp<u32>(buffers);
                o->number("size", o->length);
                if (o->op >= 7) o->text("data", bytes(o->data, o->kind));
                if (o->op == 8 && size >= 104) o->text("address", address(*gp<u64>(in + 96), *gp<u32>(in + 88)));
            }
            break;
        }
        default: keep = false;
    }
    if (std::exchange(c.th->bad_pointer, bad_before)) o->unreadable = true;
    if (keep && !o->written) o_ = std::move(o);
}

Observation::~Observation() = default;

void Observation::done(u32 status) {
    if (!o_ || c_.replaced) return;
    const u32 bad_before = std::exchange(c_.th->bad_pointer, 0);
    Observed& o = *o_;
    const bool good = nt_success(status) && status != 0x103;
    const u64 moved = good && o.iosb ? gp<IoStatusBlock>(o.iosb)->Information : 0;
    switch (o.what) {
        case What::CreateFile:
        case What::OpenFile:
            if (good) o.number("result", moved);
            break;
        case What::ReadFile:
        case What::WriteFile:
            if (good) o.number("moved", moved);
            if (good && o.what == What::ReadFile) o.text("data", bytes(o.data, moved));
            break;
        case What::Ioctl:
            if (good && o.op >= 5) o.number("moved", moved);
            if (good && (o.op == 5 || o.op == 6)) o.text("data", bytes(o.data, std::min<u64>(moved, o.kind)));
            break;
        case What::CreateKey:
            if (good && o.out) o.number("result", *gp<u32>(o.out));
            break;
        case What::QueryValue:
            if (good && o.data && (o.kind == 2 || o.kind == 4)) {  // partial information, and the same aligned
                const u64 at = o.data + (o.kind == 2 ? 4 : 0);
                o.number("type", *gp<u32>(at));
                o.number("size", *gp<u32>(at + 4));
                o.text("data", bytes(at + 8, *gp<u32>(at + 4)));
            }
            break;
        case What::CreateProcess:
            if (good && o.out) o.number("child", *gp<u64>(o.out));
            break;
        default: break;
    }
    if (std::exchange(c_.th->bad_pointer, bad_before)) o.unreadable = true;
    o.write(status, true);
    o_.reset();
}

void observe_point_set(const std::string& name, u64 at) {
    if (output() < 0) return;
    Observed o;
    o.name = "DebugPointSet", o.began = now();
    o.text("point", name.substr(name.find('+') + 1));
    o.text("address", hex(at));
    o.write(0, false);
}

bool observe_point(const std::string& name, u64 at, ucontext_t* uc) {
#ifdef __x86_64__
    constexpr u32 kMost = 64;  // of one process, all places together
    static std::atomic<u32> count{0};
    if (output() < 0) return true;
    const u32 nth = count.fetch_add(1);
    if (nth >= kMost) return false;
    auto& as = AddressSpace::get();
    Observed o;
    o.name = "DebugPoint", o.began = now();
    o.text("point", name.substr(name.find('+') + 1));
    o.text("address", hex(at));
    const u64 args[4] = {greg(uc, REG_RCX), greg(uc, REG_RDX), greg(uc, REG_R8), greg(uc, REG_R9)}, sp = uc_sp(uc);
    for (int i = 0; i < 4; ++i) o.text(("arg" + std::to_string(i + 1)).c_str(), hex(args[i]));
    if (as.readable(sp, 8)) o.text("caller", hex(*gp<u64>(sp)));
    // (data, size): the convention of the functions that SABLE knows
    if (const u64 size = std::min<u64>(args[1], kPreview); size && as.readable(args[0], size)) o.text("data", bytes(args[0], size));
    if (nth + 1 == kMost) o.number("limited", 1);
    o.write(0, false);
    return nth + 1 < kMost;
#else
    return true;
#endif
}

}  // namespace pn
