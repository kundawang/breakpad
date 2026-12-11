// corpus_gen.cc: benchmark corpus generator (not installed).
//
// Emits many small, high-density minidumps: each dump carries 24 modules
// (4 without debug identifiers) and 32 threads with no stack or context
// payloads, so a 45 MiB corpus holds ~4000 dumps while exercising exactly
// the module/thread/exception parsing the forensic tool performs.

#ifdef HAVE_CONFIG_H
#include <config.h>  // Must come first
#endif

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <string>
#include <vector>

#include "common/test_assembler.h"
#include "google_breakpad/common/minidump_format.h"
#include "processor/synth_minidump.h"

using google_breakpad::SynthMinidump::Context;
using google_breakpad::SynthMinidump::Dump;
using google_breakpad::SynthMinidump::Exception;
using google_breakpad::SynthMinidump::Memory;
using google_breakpad::SynthMinidump::Module;
using google_breakpad::SynthMinidump::String;
using google_breakpad::SynthMinidump::SystemInfo;
using google_breakpad::SynthMinidump::Thread;
using google_breakpad::test_assembler::kLittleEndian;

namespace {

const uint32_t kModulesPerDump = 36;
const uint32_t kMissingEvery = 9;  // modules 8,17,26,35 lack symbols
const uint32_t kThreadsPerDump = 64;
const uint32_t kBuildIdSize = 20;

// A small but real stack: 32 bytes of content.  It is added through
// Dump::Add(Memory*) so it appears in the memory list stream exactly as a
// real minidump's thread stack would.  Using real (rather than zero-sized)
// stacks avoids triggering benign MinidumpThread error logs during reading.
class SmallStack : public Memory {
 public:
  SmallStack(const Dump& dump, uint64_t address, uint32_t seed)
      : Memory(dump, address) {
    for (int b = 0; b < kStackBytes; ++b)
      D8(static_cast<uint8_t>((seed * 17 + b) & 0xff));
  }
  static const int kStackBytes = 16;
};

// A generic synth section carrying arbitrary bytes (CV records here).
class RawSection : public google_breakpad::SynthMinidump::Section {
 public:
  explicit RawSection(const Dump& dump)
      : google_breakpad::SynthMinidump::Section(dump) {}
};

MDVSFixedFileInfo TestVersionInfo() {
  MDVSFixedFileInfo info = {};
  info.signature = MD_VSFIXEDFILEINFO_SIGNATURE;
  info.struct_version = MD_VSFIXEDFILEINFO_VERSION;
  return info;
}

bool WriteFile(const std::string& path, const std::string& contents) {
  int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0)
    return false;
  bool ok = write(fd, contents.data(), contents.size()) ==
            static_cast<ssize_t>(contents.size());
  close(fd);
  return ok;
}

// Builds one deterministic dump.  The dump index varies module names and
// build ids so reports contain realistic distinct data without expensive
// randomness.
std::string BuildDump(uint32_t index) {
  Dump dump(MD_NORMAL, kLittleEndian);

  MDRawSystemInfo sys = SystemInfo::windows_x86;
  String csd(dump, SystemInfo::windows_x86_csd_version);
  SystemInfo system_info(dump, sys, csd);
  dump.Add(&csd);
  dump.Add(&system_info);

  // Threads: minimal MDRawThread records with a small real stack and an
  // empty context (the forensic tool never reads contexts).
  std::vector<SmallStack*> stacks;
  std::vector<Context*> contexts;
  std::vector<Thread*> threads;
  for (uint32_t t = 0; t < kThreadsPerDump; ++t) {
    auto* stack =
        new SmallStack(dump, 0x70000000ULL + t * 0x1000, index * 251 + t);
    auto* context = new Context(dump);  // intentionally empty
    auto* thread =
        new Thread(dump, 1000 + t, *stack, *context);
    stacks.push_back(stack);
    contexts.push_back(context);
    threads.push_back(thread);
    // Memory overload: appends contents and registers the memory list entry.
    dump.Add(stack);
    dump.Add(context);
    dump.Add(thread);
  }

  // Exception on the last thread, exercising exception-thread extraction.
  auto* exception_context = new Context(dump);
  Exception exception(dump, *exception_context,
                      1000 + kThreadsPerDump - 1, 0xc0000005, 0,
                      0x00400000ULL + index);
  dump.Add(exception_context);
  dump.Add(&exception);

  // Modules in deterministic address order.  Every kMissingEvery-th module
  // gets no CV record and therefore has no debug identifier.
  std::vector<String*> names;
  std::vector<RawSection*> cv_records;
  std::vector<Module*> modules;
  for (uint32_t m = 0; m < kModulesPerDump; ++m) {
    char name_buf[40];
    snprintf(name_buf, sizeof(name_buf), "module%u-%u.so", index, m);
    auto* name = new String(dump, name_buf);
    names.push_back(name);
    dump.Add(name);
    RawSection* cv = nullptr;
    if (m % kMissingEvery != kMissingEvery - 1) {
      cv = new RawSection(dump);
      cv->D32(MD_CVINFOELF_SIGNATURE);
      for (uint32_t b = 0; b < kBuildIdSize; ++b)
        cv->D8(static_cast<uint8_t>((index * 31 + m * 7 + b) & 0xff));
      cv_records.push_back(cv);
      dump.Add(cv);
    }
    auto* module = new Module(dump,
                              0x00400000ULL + m * 0x100000ULL,
                              0x000f0000,
                              *name,
                              /*time_date_stamp=*/1262805309 + index,
                              /*checksum=*/0,
                              TestVersionInfo(),
                              cv,
                              /*misc_record=*/nullptr);
    modules.push_back(module);
    dump.Add(module);
  }

  dump.Finish();
  std::string contents;
  bool ok = dump.GetContents(&contents);

  for (auto* p : stacks) delete p;
  for (auto* p : contexts) delete p;
  for (auto* p : threads) delete p;
  for (auto* p : names) delete p;
  for (auto* p : cv_records) delete p;
  for (auto* p : modules) delete p;
  delete exception_context;

  return ok ? contents : std::string();
}

}  // namespace

int main(int argc, char* argv[]) {
  if (argc != 3) {
    fprintf(stderr, "usage: %s <output-dir> <count>\n", argv[0]);
    return 2;
  }
  const char* out_dir = argv[1];
  uint32_t count = static_cast<uint32_t>(strtoul(argv[2], nullptr, 10));
  if (mkdir(out_dir, 0755) != 0 && errno != EEXIST) {
    perror("mkdir");
    return 2;
  }
  uint64_t total_bytes = 0;
  for (uint32_t i = 0; i < count; ++i) {
    std::string contents = BuildDump(i);
    if (contents.empty()) {
      fprintf(stderr, "dump %u construction failed\n", i);
      return 1;
    }
    char path[512];
    snprintf(path, sizeof(path), "%s/dump-%05u.dmp", out_dir, i);
    if (!WriteFile(path, contents)) {
      perror("write");
      return 1;
    }
    total_bytes += contents.size();
  }
  fprintf(stderr, "corpus_gen: wrote %u dumps, %.2f MiB\n", count,
          total_bytes / (1024.0 * 1024.0));
  return 0;
}
