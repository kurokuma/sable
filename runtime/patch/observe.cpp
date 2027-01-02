// SABLE: see observe.hpp. GPL-3.0.
//
// It only reads. Names and numbers are taken before the service runs, since the program may change its memory meanwhile; what the
// service returns is taken after. An address without memory reads as zeros (pass_over in trap.cpp), and is not held against the program.
#include "observe.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "cpu.hpp"
#include "file.hpp"
#include "image.hpp"
#include "object.hpp"
#include "vm.hpp"

namespace pn {
namespace {

enum class What : u8 {
    Unknown, None, CreateFile, OpenFile, ReadFile, WriteFile, SetFile, DeleteFile, CreateKey, OpenKey, SetValue, QueryValue, DeleteValue,
    DeleteKey, CreateProcess, EndProcess, Ioctl, Protect, Free,
    // on another process
    OpenProcess, WriteOther, Allocate, AllocateEx, MapView, MapViewEx, Unmap, StartThread, QueueApc, QueueApcEx, QueueApcEx2, SetContext,
    SetThread, Resume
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
        {"NtCreateUserProcess", What::CreateProcess}, {"NtTerminateProcess", What::EndProcess}, {"NtDeviceIoControlFile", What::Ioctl},
        {"NtProtectVirtualMemory", What::Protect}, {"NtFreeVirtualMemory", What::Free},
        {"NtOpenProcess", What::OpenProcess}, {"NtWriteVirtualMemory", What::WriteOther}, {"NtAllocateVirtualMemory", What::Allocate},
        {"NtAllocateVirtualMemoryEx", What::AllocateEx}, {"NtMapViewOfSection", What::MapView}, {"NtMapViewOfSectionEx", What::MapViewEx},
        {"NtUnmapViewOfSection", What::Unmap}, {"NtUnmapViewOfSectionEx", What::Unmap}, {"NtCreateThreadEx", What::StartThread},
        {"NtQueueApcThread", What::QueueApc}, {"NtQueueApcThreadEx", What::QueueApcEx}, {"NtQueueApcThreadEx2", What::QueueApcEx2},
        {"NtSetContextThread", What::SetContext}, {"NtSetInformationThread", What::SetThread}, {"NtResumeThread", What::Resume}};
    w = What::None;
    for (auto& [n, k] : kNames)
        if (name && n == name) w = k;
    known[ssn & 0xFFF].store(w, std::memory_order_relaxed);
    return w;
}

constexpr u32 kPreview = 64;
constexpr u32 kValue = 1024;  // of a registry value: a command line that starts at logon has to be readable
constexpr size_t kText = 1024;

u64 now() {
    timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return static_cast<u64>(t.tv_sec) * 1000000000ull + static_cast<u64>(t.tv_nsec);
}

std::string bytes(u64 at, u64 size, u32 most = kPreview) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    if (!at) return out;
    for (u64 i = 0; i < std::min<u64>(size, most); ++i) {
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

// What is at an address of the program's, if there is anything.
bool peek(void* to, u64 from, u64 size) {
    const iovec mine{to, size}, there{reinterpret_cast<void*>(from), size};
    return from && process_vm_readv(getpid(), &mine, 1, &there, 1, 0) == static_cast<ssize_t>(size);
}
bool poke(u64 to, const void* from, u64 size) {
    const iovec mine{const_cast<void*>(from), size}, there{reinterpret_cast<void*>(to), size};
    return to && process_vm_writev(getpid(), &mine, 1, &there, 1, 0) == static_cast<ssize_t>(size);
}

// Of apis.hpp: memory that is ours, and a page that is kept as all ends.
bool added(u64 at);
void addresses(u64 page, const char* body, size_t size, u64 allocation);

// Whose the handle is, of a process or a thread, when that is not this process; otherwise 0.
u64 another(u64 handle) {
    if (handle >= ~5ull) return 0;  // the current process, thread and their tokens
    auto o = handles().get(handle);
    u64 pid = 0;
    if (o && o->type == ObjType::Process) pid = static_cast<Process&>(*o).pid;
    if (o && o->type == ObjType::Thread)
        if (const auto& p = static_cast<Thread&>(*o).remote) pid = p->pid;
    return pid == process().pid ? 0 : pid;
}

// What the program has in its own memory: pages that are not empty, of its own image and of what it allocated. An entry without a size
// is the last one; its flag says whether that is all. Of the others it says when they were taken. What was written to another process
// has the address there, and that process as its type.
struct Piece {
    u64 address, allocation, at;
    u32 size, protect, type, flag;
};
static_assert(sizeof(Piece) == 40);

enum Why : u32 { kAtExit = 0, kMadeExecutable = 1, kFreed = 2, kStopped = 3, kGiven = 4 };
constexpr u32 kWritable = 0xCC, kExecutable = 0xF0, kPrivate = 0x20000, kImage = 0x1000000;

// One file for each process. Only of itself, and only so much: what it does on its way has an allowance of its own, so that it cannot
// use up what is for its end.
class Memory {
public:
    static Memory& get() {
        static Memory* m = new Memory;  // never destroyed: threads may still run as the process ends
        return *m;
    }

    // All that it can write to or that it may have written and can run, as it ends or is about to be stopped.
    void finish(Why why) {
        std::lock_guard lk(mu_);
        if (!open()) return;
        auto& as = AddressSpace::get();
        MemInfo m;
        bool changed = false, rewritten = false;
        u64 image_at = 0;
        u32 left = 2u << 20;
        for (int pass = 0; pass < 3; ++pass)  // its image, then code, then data
            for (u64 a = 0x10000; a < as.limit() && as.query(a, m, &changed) && m.RegionSize; a = m.BaseAddress + m.RegionSize) {
                const bool run = m.Protect & kExecutable, image = m.Type == kImage;
                if (m.State != 0x1000 || m.Protect & 0x100 || (m.Protect & 0xFF) == 1) continue;
                if (image && pass == 0 && m.AllocationBase != image_at) image_at = m.AllocationBase, rewritten = brought(a) && unpacked(a);
                if (!(m.Protect & kWritable) && !(run && (!image || changed)) && !(image && rewritten)) continue;
                if (added(a)) continue;
                if (image ? pass != 0 || !brought(a) : m.Type != kPrivate || pass != (run ? 1 : 2)) continue;
                if (!pages(m.BaseAddress, m.BaseAddress + m.RegionSize, m, why, left)) whole_ = false;
            }
        const Piece end{0, 0, now(), 0, 0, 0, whole_ && good_};
        [[maybe_unused]] const ssize_t n = ::write(file_, &end, sizeof end);
        ::close(file_);
        ended_ = true;
    }

    // Code that it wrote: before it is closed for writing, or before it goes.
    void code(u64 start, u64 size, Why why) {
        std::lock_guard lk(mu_);
        if (ended_ || !start || size > 1ull << 40) return;
        auto& as = AddressSpace::get();
        MemInfo m;
        if (!size) {
            if (!as.query(start, m) || m.State == 0x10000) return;
            start = m.AllocationBase;
        }
        const u64 allocation = start, end = size ? start + size : as.limit();
        for (u64 a = start & ~0xFFFull; a < end && as.query(a, m) && m.RegionSize; a = m.BaseAddress + m.RegionSize) {
            if (!size && m.AllocationBase != allocation) break;
            if (m.State != 0x1000 || m.Protect & 0x100 || !(m.Protect & wanted(why, m.Type == kImage))) continue;
            if (m.Type != kPrivate && !(m.Type == kImage && (why == kFreed ? brought(a) : own(a)))) continue;
            if (!open()) return;
            if (!pages(a, std::min(m.BaseAddress + m.RegionSize, end), m, why, code_left_)) whole_ = false;
        }
    }

    // What it writes to another process.
    void given(u64 pid, u64 to, u64 from, u64 size) {
        std::lock_guard lk(mu_);
        if (ended_ || size < kPreview || !open()) return;
        std::string body(std::min<u64>(size, given_left_), 0);
        const iovec mine{body.data(), body.size()}, there{reinterpret_cast<void*>(from), body.size()};
        const ssize_t n = body.empty() ? 0 : process_vm_readv(getpid(), &mine, 1, &there, 1, 0);
        if (n < static_cast<ssize_t>(size)) whole_ = false;
        if (n <= 0) return;
        const Piece p{to, 0, now(), static_cast<u32>(n), 0, static_cast<u32>(pid), kGiven};
        given_left_ -= static_cast<u32>(n);
        good_ = good_ && ::write(file_, &p, sizeof p) == sizeof p && ::write(file_, body.data(), static_cast<size_t>(n)) == n;
    }

private:
    static u32 wanted(Why why, bool image) { return why == kFreed ? kExecutable | (image ? kWritable : 0) : kWritable; }
    // An image that is not a part of Windows: a library that is being looked at, or one that came with the program.
    bool brought(u64 at) {
        static constexpr std::u16string_view kWindows = u"\\??\\c:\\windows\\";
        auto s = AddressSpace::get().section_at(at);
        if (!s || s->nt_path.size() < 4 || s->nt_path.compare(0, 4, u"\\??\\")) return false;
        bool windows = s->nt_path.size() > kWindows.size();
        for (size_t i = 0; windows && i < kWindows.size(); ++i) {
            const char16_t ch = s->nt_path[i];
            windows = (ch >= u'A' && ch <= u'Z' ? ch + 32 : ch) == kWindows[i];
        }
        return !windows || s->nt_path == process().image_path;
    }
    // An image with code that was written since it was loaded: then its headers and constants are kept as well, to put it together again.
    static bool unpacked(u64 base) {
        auto& as = AddressSpace::get();
        MemInfo m;
        bool changed = false;
        for (u64 a = base; as.query(a, m, &changed) && m.RegionSize && m.AllocationBase == base; a = m.BaseAddress + m.RegionSize)
            if (m.State == 0x1000 && m.Protect & kExecutable && (changed || m.Protect & kWritable)) return true;
        return false;
    }
    bool own(u64 at) {
        auto s = AddressSpace::get().section_at(at);
        return s && s->nt_path == process().image_path;
    }
    bool open() {
        if (ended_ || tried_) return !ended_ && file_ >= 0;
        tried_ = true;
        const char* to = std::getenv("SABLE_MEMORY");
        if (!to) return false;
        const u32 pid = static_cast<u32>(process().pid);
        const int f = ::open((std::string(to) + "." + std::to_string(pid)).c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (f < 0) return false;
        file_ = ::fcntl(f, F_DUPFD_CLOEXEC, 400);
        if (file_ < 0) file_ = f;
        else ::close(f);
        const u32 head[4] = {0x4C424153, 0x4D454D45, 1, pid};  // "SABLEMEM", version
        good_ = ::write(file_, head, sizeof head) == sizeof head;
        return true;
    }
    // False when there was no room for all of it.
    bool pages(u64 from, u64 to, const MemInfo& m, Why why, u32& left) {
        constexpr u32 kPage = 4096;
        std::string body;
        Piece p{};
        auto flush = [&] {
            if (body.empty()) return;
            p.size = static_cast<u32>(body.size());
            const u64 sum = std::hash<std::string>{}(body);
            if (why == kAtExit || why == kStopped || std::exchange(seen_[p.address], sum) != sum) {  // the same again says nothing new
                left -= p.size;
                good_ = good_ && ::write(file_, &p, sizeof p) == sizeof p &&
                        ::write(file_, body.data(), body.size()) == static_cast<ssize_t>(body.size());
            }
            body.clear();
        };
        for (u64 at = from; at < to; at += kPage) {
            char page[kPage];
            const iovec mine{page, kPage}, there{reinterpret_cast<void*>(at), kPage};
            const bool some = process_vm_readv(getpid(), &mine, 1, &there, 1, 0) == kPage &&
                              std::any_of(page, page + kPage, [](char c) { return c != 0; });
            if (!some) {
                flush();
                continue;
            }
            if (why == kAtExit || why == kStopped) addresses(at, page, kPage, m.AllocationBase);
            if (body.size() + kPage > left) return flush(), false;
            if (body.empty()) p = {at, m.AllocationBase, now(), 0, m.Protect, m.Type, why};
            body.append(page, kPage);
        }
        flush();
        return true;
    }

    std::mutex mu_;
    std::map<u64, u64> seen_;
    int file_ = -1;
    u32 code_left_ = 1u << 20, given_left_ = 1u << 20;
    bool tried_ = false, ended_ = false, good_ = true, whole_ = true;
};

// Programs that run scripts, and .NET, hand what they are about to run to amsi.dll, after whatever hid it was undone. Without a scanner
// on the machine they are told that there is none, and hand over nothing. Here the seven functions of amsi.dll that they call answer as
// those of a machine whose scanner finds nothing, and what they are given is kept. An int 3 stands at the start of each.
struct Given {
    u32 magic, kind;
    u64 at;
    u32 process, thread, app, name, full, kept;
};
static_assert(sizeof(Given) == 40);

class Scans {
public:
    enum Kind : u32 { kBuffer = 0, kString = 1, kOperation = 2, kNoMore = 3, kChanged = 4 };
    static Scans& get() {
        static Scans* s = new Scans;
        return *s;
    }

    void mapped(const std::string& path, u64 base) {
        if (!std::getenv("SABLE_SCRIPTS") || !ours(path)) return;
        std::lock_guard lk(mu_);
        const u64 end = base + *gp<u32>(base + *gp<u32>(base + 0x3C) + 0x50);
        std::erase_if(places_, [&](auto& p) { return p.first >= base && p.first < end; });
        for (u32 i = 0; i < std::size(kFunctions); ++i) {
            const u64 at = pe_export(base, kFunctions[i].name);
            if (!at || at >= end) continue;
            void* page = gp<void>(at & ~0xFFFull);
            if (mprotect(page, 4096, PROT_READ | PROT_WRITE)) continue;
            *gp<u8>(at) = 0xCC;
            mprotect(page, 4096, PROT_READ | PROT_EXEC);
            places_[at] = i;
        }
    }

#ifdef __x86_64__
    bool call(ucontext_t* uc) {
        u32 which;
        {
            std::lock_guard lk(mu_);
            const auto it = places_.find(uc_pc(uc) - 1);
            if (it == places_.end()) return false;
            which = it->second;
        }
        const bool narrow_mode = static_cast<u16>(greg(uc, REG_CSGSFS)) == 0x23;
        const u32 count = kFunctions[which].arguments;
        const u64 sp = uc_sp(uc), slot = narrow_mode ? 4 : 8;
        u64 back = 0, a[6] = {};
        if (!peek(&back, sp, slot)) return false;
        for (u32 i = 0; i < count; ++i) {
            if (!narrow_mode && i < 4) a[i] = greg(uc, (const int[]){REG_RCX, REG_RDX, REG_R8, REG_R9}[i]);
            else peek(&a[i], sp + slot * (i + 1), slot);
        }
        if (which == kScanBuffer || which == kNotify) a[2] = static_cast<u32>(a[2]);
        uc_result(uc) = answer(which, a, slot);
        uc_pc(uc) = back;
        uc_sp(uc) = sp + slot + (narrow_mode ? 4 * count : 0);
        return true;
    }
#endif

    // At the end: whether the program took the places away, so that there may have been more than what is here.
    void finish() {
        std::lock_guard lk(mu_);
        for (auto& [at, which] : places_) {
            auto s = AddressSpace::get().section_at(at);
            u8 now_there = 0xCC;
            if (!s || !ours(narrow(s->nt_path)) || !peek(&now_there, at, 1) || now_there == 0xCC) continue;
            put(kChanged, {}, {}, {}, 0);
            return;
        }
    }

private:
    struct Function {
        const char* name;
        u32 arguments;
    };
    enum : u32 { kInitialize, kUninitialize, kOpen, kClose, kScanBuffer, kScanString, kNotify };
    static constexpr Function kFunctions[] = {{"AmsiInitialize", 2}, {"AmsiUninitialize", 1}, {"AmsiOpenSession", 2}, {"AmsiCloseSession", 2},
                                              {"AmsiScanBuffer", 6}, {"AmsiScanString", 5}, {"AmsiNotifyOperation", 5}};
    static constexpr u32 kSlots = 64, kSlot = 1024, kMagic = 0x49534D41, kInvalid = 0x80070057, kNoMemory = 0x8007000E;
    static constexpr u32 kMostOfOne = 1u << 20, kMostNames = 1000;  // bytes

    static bool ours(const std::string& path) {
        auto ends = [&](std::string_view with) {
            if (path.size() < with.size()) return false;
            for (size_t i = 0, from = path.size() - with.size(); i < with.size(); ++i) {
                const char c = path[from + i];
                if ((c >= 'A' && c <= 'Z' ? c + 32 : c) != with[i]) return false;
            }
            return true;
        };
        return ends("\\windows\\system32\\amsi.dll") || ends("\\windows\\syswow64\\amsi.dll");
    }
    // Text up to its zero, page by page, as it may end where the memory does.
    static std::string text(u64 from, u64 most, u64& full) {
        std::string out;
        full = 0;
        char part[4096];
        for (u64 at = from; at && full < 64u << 20;) {
            const u64 size = 4096 - (at & 4095);
            if (at & 1 || !peek(part, at, size)) break;
            u64 n = 0;
            while (n < size && (part[n] || part[n + 1])) n += 2;
            if (out.size() < most) out.append(part, std::min(n, most - out.size()));
            full += n, at += size;
            if (n < size) break;
        }
        return out;
    }

    u32 answer(u32 which, const u64* a, u64 slot) {
        std::lock_guard lk(mu_);
        if (which == kInitialize) return begin(a[0], a[1], slot);
        if (which == kUninitialize || which == kClose) return 0;
        u32 magic = 0;
        u64 app_at = 0, full = 0;
        const bool good = peek(&magic, a[0], 4) && magic == kMagic && peek(&app_at, a[0] + slot, slot) && app_at;
        if (which == kOpen) {
            const u64 session = ++sessions_;
            return good && poke(a[1], &session, slot) ? 0 : kInvalid;
        }
        // What it holds is kept even when the program spoiled the context, which is then told, as Windows does.
        const std::string app = text(app_at, kMostNames, full);
        const u64 name_at = which == kScanString ? a[2] : a[3], result_at = which == kScanBuffer ? a[5] : a[4];
        const std::string name = text(name_at, kMostNames, full);
        std::string body;
        full = 0;
        if (which == kScanString) body = text(a[1], kMostOfOne, full);
        else if (a[1] && a[2]) {
            full = a[2];
            body.resize(std::min<u64>(full, kMostOfOne));
            const iovec mine{body.data(), body.size()}, there{reinterpret_cast<void*>(a[1]), body.size()};
            const ssize_t n = process_vm_readv(getpid(), &mine, 1, &there, 1, 0);
            body.resize(n > 0 ? static_cast<size_t>(n) : 0);
        }
        if (full) put(which == kScanString ? kString : which == kNotify ? kOperation : kBuffer, app, name, body, full);
        const u32 nothing_found = 1;  // AMSI_RESULT_NOT_DETECTED
        return good && full && poke(result_at, &nothing_found, 4) ? 0 : kInvalid;
    }

    // HAMSICONTEXT: the mark, the name of the program, something that is not null, the number of the session.
    u32 begin(u64 name_at, u64 to, u64 slot) {
        u64 full = 0;
        std::string app = text(name_at, kMostNames - 64, full);
        if (app.empty() || !to) return kInvalid;
        if (!table_) {
            u64 base = 0, size = kSlots * kSlot;
            if (!nt_success(AddressSpace::get().allocate(base, size, 0x3000, 4))) return kNoMemory;
            table_ = base;
        }
        size_t n = static_cast<size_t>(std::find(apps_.begin(), apps_.end(), app) - apps_.begin());
        if (n == apps_.size() && n == kSlots) --n;
        else if (n == apps_.size()) apps_.push_back(app);
        const u64 at = table_ + n * kSlot, name_there = at + 32;
        app.append(2, 0);
        u8 context[32] = {};
        std::memcpy(context, &kMagic, 4), std::memcpy(context + slot, &name_there, slot), std::memcpy(context + 2 * slot, &name_there, slot);
        return poke(name_there, app.data(), app.size()) && poke(at, context, sizeof context) && poke(to, &at, slot) ? 0 : kNoMemory;
    }

    void put(Kind kind, const std::string& app, const std::string& name, const std::string& body, u64 full) {
        if (full_ && kind != kChanged) return;
        if (kind != kChanged && !seen_.insert(std::hash<std::string>{}(name + body) ^ full).second) return;  // the same again
        if (file_ < 0) {
            const char* path = std::getenv("SABLE_SCRIPTS");
            const int f = path ? ::open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600) : -1;
            if (f < 0) return;
            file_ = ::fcntl(f, F_DUPFD_CLOEXEC, 400);
            if (file_ < 0) file_ = f;
            else ::close(f);
        }
        Given g{0x4E414353, kind, now(), static_cast<u32>(process().pid), static_cast<u32>(t_self ? t_self->tid : 0),
                static_cast<u32>(app.size()), static_cast<u32>(name.size()), static_cast<u32>(std::min<u64>(full, ~0u)), static_cast<u32>(body.size())};
        if (body.size() > left_ || seen_.size() > 4096) g.kind = kNoMore, g.app = g.name = g.full = g.kept = 0, full_ = true;
        else left_ -= static_cast<u32>(body.size());
        // At once, so that what several processes write does not mix.
        const iovec all[4] = {{&g, sizeof g}, {const_cast<char*>(app.data()), g.app}, {const_cast<char*>(name.data()), g.name},
                              {const_cast<char*>(body.data()), g.kept}};
        [[maybe_unused]] const ssize_t n = ::writev(file_, all, 4);
    }

    std::mutex mu_;
    std::map<u64, u32> places_;
    std::vector<std::string> apps_;
    std::set<u64> seen_;
    u64 table_ = 0, sessions_ = 0;
    int file_ = -1;
    u32 left_ = 4u << 20;
    bool full_ = false;
};

void finish_all(Why why);

// The guest's init makes this file when the time is over, and waits a little before it ends all.
void* wait_for_stop(void*) {
    const char* path = std::getenv("SABLE_STOP");
    const timespec tenth{0, 100000000};
    while (::access(path, F_OK)) nanosleep(&tenth, nullptr);
    finish_all(kStopped);
    return nullptr;
}

void watch_for_stop() {
    if (!std::getenv("SABLE_STOP")) return;
    sigset_t all, before;
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &before);  // what comes for the program's threads is not for this one
    pthread_t t;
    if (!pthread_create(&t, nullptr, wait_for_stop, nullptr)) pthread_detach(t);
    pthread_sigmask(SIG_SETMASK, &before, nullptr);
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

}  // namespace pn

#include "apis.hpp"

namespace pn {
namespace {

bool added(u64 at) { return Apis::get().mine(at); }
void addresses(u64 page, const char* body, size_t size, u64 allocation) { Apis::get().addresses(page, body, size, allocation); }
void finish_all(Why why) {
    Scans::get().finish();
    Memory::get().finish(why);
    Apis::get().finish();
}

}  // namespace

Observation::Observation(u32 ssn, const char* name, Call& c) : c_(c) {
    if (output() < 0 || (ssn & 0x1000) || !c.th) return;
    static std::once_flag first;  // each program has a host process of its own
    std::call_once(first, [] {
        Observed start;
        start.name = "ProcessStart", start.began = now();
        start.wide("path", process().image_path);
        start.wide("command", process().command_line);
        start.write(0, false);
        watch_for_stop();
    });
    const What what = what_of(ssn, name);
    if (what == What::None) return;
    const u32 bad_before = std::exchange(c.th->bad_pointer, 0);
    auto o = std::make_unique<Observed>();
    o->what = what, o->name = name, o->began = now();
    bool keep = true;
    auto other = [&](u64 handle) {
        const u64 pid = another(handle);
        if (pid) o->number("process", pid);
        return pid != 0;
    };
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
            o->text("data", bytes(c.arg(4), c.arg32(5), kValue));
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
            if (keep && c.arg(0) == ~0ull) finish_all(kAtExit), o->write(0, false);  // it does not come back
            break;
        case What::Ioctl: {
            auto f = handles().get(c.arg(0));
            const u32 code = c.arg32(5), size = c.arg32(7);
            const u64 in = c.arg(6);
            o->op = code >> 2 & 0x3FF;
            keep = f && f->type == ObjType::File && static_cast<File&>(*f).dev == Device::Afd && code >> 12 == 0x12 && in &&
                   (o->op <= 1 || (o->op >= 5 && o->op <= 8) || o->op == 49 || o->op == 51 || o->op == 52);
            if (!keep) break;
            o->iosb = c.arg(4);
            // What a 32-bit program passes here has its own layout: pointers and handles of four bytes.
            auto word = [](u64 at, u32 off, u32 off32) -> u64 { return g_wow ? *gp<u32>(at + off32) : *gp<u64>(at + off); };
            auto dword = [](u64 at, u32 off, u32 off32) { return *gp<u32>(at + (g_wow ? off32 : off)); };
            auto room = [&](u32 need, u32 need32) { return size >= (g_wow ? need32 : need); };
            u64 socket = c.arg(0);
            if (o->op == 1 && room(24, 12) && word(in, 16, 8)) socket = word(in, 16, 8);  // asked through the helper device
            o->number("socket", socket);
            o->number("op", o->op);
            const u32 after = g_wow ? 12 : 24;
            if (o->op == 0 && size > 4) o->text("address", address(in + 4, size - 4));
            if (o->op == 1 && size > after) o->text("address", address(in + after, size - after));
            if (o->op == 49 && size >= 20) {  // at 4, or packed at 2, or within a TRANSPORT_ADDRESS at 10
                auto family = [&](u32 at) { return size >= at + 16 && (*gp<u16>(in + at) == 2 || *gp<u16>(in + at) == 23); };
                const u32 at = family(2) ? 2 : !family(4) && *gp<u32>(in + 4) == 1 && family(10) ? 10 : 4;
                o->text("address", address(in + at, size - at));
            }
            if (o->op >= 5 && o->op != 49 && room(16, 12)) {  // {WSABUF*, count, ...}, a WSABUF is {ULONG length; char*}
                const u64 buffers = word(in, 0, 0);
                const u32 count = std::min<u32>(dword(in, 8, 4), 64);
                for (u32 i = 0; buffers && i < count; ++i) o->length += *gp<u32>(buffers + i * (g_wow ? 8 : 16));
                if (buffers && count) o->data = word(buffers, 8, 4), o->kind = *gp<u32>(buffers);
                o->number("size", o->length);
                if (o->op == 7 || o->op == 8 || o->op == 52) o->text("data", bytes(o->data, o->kind));
                if (o->op == 8 && room(104, 56)) o->text("address", address(word(in, 96, 52), dword(in, 88, 48)));
                if (o->op == 52 && room(56, 32) && word(in, 24, 16)) o->text("address", address(word(in, 24, 16), dword(in, 32, 20)));
            }
            break;
        }
        case What::Protect:
        case What::Free:
            if (what == What::Protect && other(c.arg(0))) {
                o->number("protect", c.arg32(3));
                if (c.arg(1)) o->text("address", hex(*gp<u64>(c.arg(1))));
                if (c.arg(2)) o->number("size", *gp<u64>(c.arg(2)));
                break;
            }
            keep = false;  // not a line of its own: what matters is what was there
            if (c.arg(0) != ~0ull || !c.arg(1) || !c.arg(2)) break;
            if (what == What::Free) Memory::get().code(*gp<u64>(c.arg(1)), *gp<u64>(c.arg(2)), kFreed);
            else if (c.arg32(3) & kExecutable) Memory::get().code(*gp<u64>(c.arg(1)), *gp<u64>(c.arg(2)), kMadeExecutable);
            break;
        case What::OpenProcess: {
            const u64 pid = c.arg(3) ? *gp<u64>(c.arg(3)) : 0;
            keep = pid && pid != process().pid;
            o->number("process", pid);
            o->number("access", c.arg32(1));
            break;
        }
        case What::WriteOther:
            if (!(keep = other(c.arg(0)))) break;
            o->text("address", hex(c.arg(1)));
            o->number("size", c.arg(3));
            o->text("data", bytes(c.arg(2), c.arg(3)));
            Memory::get().given(another(c.arg(0)), c.arg(1), c.arg(2), c.arg(3));
            break;
        case What::Allocate:
        case What::AllocateEx: {
            const bool ex = what == What::AllocateEx;
            if (!(keep = other(c.arg(0)))) break;
            o->out = c.arg(1);
            if (const u64 size = c.arg(ex ? 2 : 3)) o->number("size", *gp<u64>(size));
            o->number("protect", c.arg32(ex ? 4 : 5));
            break;
        }
        case What::MapView:
        case What::MapViewEx:
            if (!(keep = other(c.arg(1)))) break;
            o->out = c.arg(2);
            o->number("protect", c.arg32(what == What::MapView ? 9 : 6));
            break;
        case What::Unmap:
            if ((keep = other(c.arg(0)))) o->text("address", hex(c.arg(1)));
            else if (c.arg(0) == ~0ull) Memory::get().code(c.arg(1), 0, kFreed), Apis::get().unmapped(c.arg(1));  // a library that goes
            break;
        case What::StartThread:
            if (!(keep = other(c.arg(3)))) break;
            o->text("start", hex(c.arg(4)));
            o->number("suspended", c.arg32(6) & 1);
            break;
        case What::QueueApc:
        case What::QueueApcEx:
        case What::QueueApcEx2:
            if ((keep = other(c.arg(0)))) o->text("start", hex(c.arg(what == What::QueueApc ? 1 : what == What::QueueApcEx ? 2 : 3)));
            break;
        case What::SetContext:  // where it goes on, and what it is told to start with (RCX)
            if (!(keep = other(c.arg(0))) || !c.arg(1)) break;
            o->text("start", hex(*gp<u64>(c.arg(1) + 0xF8)));
            o->text("entry", hex(*gp<u64>(c.arg(1) + 0x80)));
            break;
        case What::SetThread:  // ThreadWow64Context: the same for a 32-bit program (EIP, EAX)
            if (!(keep = c.arg32(1) == 0x1D && other(c.arg(0))) || !c.arg(2)) break;
            o->text("start", hex(*gp<u32>(c.arg(2) + 0xB8)));
            o->text("entry", hex(*gp<u32>(c.arg(2) + 0xB0)));
            break;
        case What::Resume: keep = other(c.arg(0)); break;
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
            if (good && (o.op == 5 || o.op == 6 || o.op == 51)) o.text("data", bytes(o.data, std::min<u64>(moved, o.kind)));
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
        case What::Allocate:
        case What::AllocateEx:
        case What::MapView:
        case What::MapViewEx:
            if (good && o.out) o.text("address", hex(*gp<u64>(o.out)));
            break;
        default: break;
    }
    if (std::exchange(c_.th->bad_pointer, bad_before)) o.unreadable = true;
    o.write(status, true);
    o_.reset();
}

void observe_image(const std::string& path, u64 base) {
    Scans::get().mapped(path, base);
    Apis::get().mapped(path, base);
}

bool observe_call(ucontext_t* uc) {
#ifdef __x86_64__
    return Scans::get().call(uc) || Apis::get().call(uc);
#else
    return false;
#endif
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
