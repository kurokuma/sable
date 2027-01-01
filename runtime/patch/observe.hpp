// SABLE: records what a program asks of files, the registry, processes and sockets, with its arguments.
// Added to PocketNT 0.6.1 by the SABLE project, 2027-01-01. GPL-3.0, as the rest. This changed version is not PocketNT.
#pragma once
#include <ucontext.h>

#include <memory>
#include <string>

#include "syscall.hpp"

namespace pn {

struct Observed;

// One line of JSON for each service it knows, written when the service is done, to the file that SABLE_OBSERVE names. Off without it.
class Observation {
public:
    Observation(u32 ssn, const char* name, Call& c);
    ~Observation();
    Observation(const Observation&) = delete;
    void done(u32 status);

private:
    Call& c_;
    std::unique_ptr<Observed> o_;
};

// The places that POCKETNT_BREAK names (x64). debug.cpp keeps an int 3 there and runs the instruction that it stands for, so the program
// goes its own way. These two only read.
void observe_point_set(const std::string& name, u64 at);
// False once there were enough of them: the place is then left as it was.
bool observe_point(const std::string& name, u64 at, ucontext_t* uc);

}  // namespace pn
