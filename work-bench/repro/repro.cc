#ifdef HAVE_CONFIG_H
#include <config.h>
#endif
#include <atomic>
#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

#include "common/test_assembler.h"
#include "google_breakpad/common/minidump_format.h"
#include "google_breakpad/processor/minidump_forensics.h"
#include "processor/synth_minidump.h"

using namespace google_breakpad;
using google_breakpad::SynthMinidump::Context;
using google_breakpad::SynthMinidump::Dump;
using google_breakpad::SynthMinidump::Exception;
using google_breakpad::SynthMinidump::Memory;
using google_breakpad::SynthMinidump::Module;
using google_breakpad::SynthMinidump::Section;
using google_breakpad::SynthMinidump::String;
using google_breakpad::SynthMinidump::SystemInfo;
using google_breakpad::SynthMinidump::Thread;
using google_breakpad::test_assembler::kLittleEndian;

class EmptyStack : public Memory {
 public:
  explicit EmptyStack(const Dump& dump, uint64_t address)
      : Memory(dump, address) {}
};
class RawSection : public Section {
 public:
  explicit RawSection(const Dump& dump) : Section(dump) {}
};
MDVSFixedFileInfo TestVersionInfo() {
  MDVSFixedFileInfo info = {};
  info.signature = MD_VSFIXEDFILEINFO_SIGNATURE;
  info.struct_version = MD_VSFIXEDFILEINFO_VERSION;
  return info;
}

int main() {
  Dump dump(MD_NORMAL, kLittleEndian);
  String csd(dump, SystemInfo::windows_x86_csd_version);
  SystemInfo system_info(dump, SystemInfo::windows_x86, csd);
  dump.Add(&csd);
  dump.Add(&system_info);

  std::vector<EmptyStack*> stacks;
  std::vector<Context*> contexts;
  std::vector<Thread*> threads;
  for (uint32_t t = 0; t < 4; ++t) {
    auto* stack = new EmptyStack(dump, 0x50000000ULL + t * 0x1000);
    auto* context = new Context(dump);
    auto* thread = new Thread(dump, 2000 + t, *stack, *context);
    stacks.push_back(stack);
    contexts.push_back(context);
    threads.push_back(thread);
    dump.Add(static_cast<Section*>(stack));
    dump.Add(context);
    dump.Add(thread);
  }
  auto* xctx = new Context(dump);
  auto* exc = new Exception(dump, *xctx, 2002, 11, 0, 0x400000);
  dump.Add(xctx);
  dump.Add(exc);

  std::vector<String*> names;
  std::vector<RawSection*> cvs;
  std::vector<Module*> mods;
  uint32_t modules[] = {3, 1, 4, 1, 5};
  for (uint32_t m : modules) {
    char buf[32];
    snprintf(buf, sizeof(buf), "lib%u.so", m);
    auto* name = new String(dump, buf);
    names.push_back(name);
    dump.Add(name);
    RawSection* cv = new RawSection(dump);
    cv->D32(MD_CVINFOELF_SIGNATURE);
    for (int b = 0; b < 20; ++b) cv->D8((uint8_t)((m * 13 + b) & 0xff));
    cvs.push_back(cv);
    dump.Add(cv);
    auto* mod = new Module(dump, 0x400000ULL + m * 0x100000ULL, 0xf0000,
                           *name, 1262805309, 0, TestVersionInfo(), cv,
                           nullptr);
    mods.push_back(mod);
    dump.Add(mod);
  }
  dump.Finish();
  std::string contents;
  bool ok = dump.GetContents(&contents);
  printf("GetContents=%d size=%zu\n", ok, contents.size());
  std::ofstream out("/tmp/repro.dmp", std::ios::binary);
  out.write(contents.data(), contents.size());
  out.close();

  ForensicAnalyzer analyzer;
  ForensicResult result;
  bool r = analyzer.Analyze("/tmp/repro.dmp", &result);
  printf("Analyze=%d readable=%d modules=%u threads=%u exc=%d gaps=%u\n", r,
         result.readable, result.module_count, result.thread_count,
         result.has_exception, result.missing_symbol_count);
  for (auto* p : stacks) delete p;
  for (auto* p : contexts) delete p;
  for (auto* p : threads) delete p;
  for (auto* p : names) delete p;
  for (auto* p : cvs) delete p;
  for (auto* p : mods) delete p;
  delete xctx;
  return 0;
}
