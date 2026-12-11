// Copyright 2026 Google LLC
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
//     * Redistributions of source code must retain the above copyright
// notice, this list of conditions and the following disclaimer.
//     * Redistributions in binary form must reproduce the above
// copyright notice, this list of conditions and the following disclaimer
// in the documentation and/or other materials provided with the
// distribution.
//     * Neither the name of Google LLC nor the names of its
// contributors may be used to endorse or promote products derived from
// this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
// "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
// LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
// A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
// OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
// LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
// DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
// THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

// minidump_forensics_unittest.cc: covers single-dump analysis (module order,
// debug-identifier gap detection, thread counts and exception threads) and
// the bounded/resumable batch lifecycle (cancellation, truncation, restart
// and prefix integrity).

#ifdef HAVE_CONFIG_H
#include <config.h>  // Must come first
#endif

#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "common/test_assembler.h"
#include "google_breakpad/common/minidump_format.h"
#include "google_breakpad/processor/minidump_forensics.h"
#include "processor/synth_minidump.h"
#include "breakpad_googletest_includes.h"

namespace google_breakpad {

using google_breakpad::ForensicAnalyzer;
using google_breakpad::ForensicOptions;
using google_breakpad::ForensicResult;
using google_breakpad::ForensicRunner;
using google_breakpad::ForensicRunStatus;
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

namespace {

// A zero-sized stack section whose label still resolves once added to a
// dump; the resulting MDRawThread carries an empty stack descriptor.
class EmptyStack : public Memory {
 public:
  explicit EmptyStack(const Dump& dump, uint64_t address)
      : Memory(dump, address) {}
};

// A generic synth section carrying arbitrary bytes (used for CV records),
// which Dump::Add(Section*) can append directly.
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

// Builds a dump with |module_count| modules in fixed order. Modules whose
// index is in |missing_indices| carry no CodeView record and therefore have
// no debug identifier.  |thread_count| threads and one exception stream
// targeting |exception_thread| are added when requested.
std::string BuildDump(uint32_t thread_count,
                      const std::vector<uint32_t>& module_indices,
                      const std::vector<uint32_t>& missing_indices,
                      bool with_exception,
                      uint32_t exception_thread,
                      uint32_t exception_code) {
  Dump dump(MD_NORMAL, kLittleEndian);

  String csd(dump, SystemInfo::windows_x86_csd_version);
  SystemInfo system_info(dump, SystemInfo::windows_x86, csd);
  dump.Add(&csd);
  dump.Add(&system_info);

  std::vector<EmptyStack*> stacks;
  std::vector<Context*> contexts;
  std::vector<Thread*> threads;
  for (uint32_t t = 0; t < thread_count; ++t) {
    auto* stack = new EmptyStack(dump, 0x50000000ULL + t * 0x1000);
    auto* context = new Context(dump);
    auto* thread = new Thread(dump, 2000 + t, *stack, *context);
    stacks.push_back(stack);
    contexts.push_back(context);
    threads.push_back(thread);
    dump.Add(static_cast<google_breakpad::SynthMinidump::Section*>(stack));
    dump.Add(context);
    dump.Add(thread);
  }

  if (with_exception) {
    auto* exception_context = new Context(dump);
    auto* exception =
        new Exception(dump, *exception_context, 2000 + exception_thread,
                      exception_code, 0, 0x00400000ULL);
    dump.Add(exception_context);
    dump.Add(exception);
  }

  std::vector<String*> names;
  std::vector<RawSection*> cv_records;
  std::vector<Module*> modules;
  for (uint32_t m : module_indices) {
    char name_buf[32];
    snprintf(name_buf, sizeof(name_buf), "lib%u.so", m);
    auto* name = new String(dump, name_buf);
    names.push_back(name);
    dump.Add(name);

    bool missing = std::find(missing_indices.begin(), missing_indices.end(),
                             m) != missing_indices.end();
    RawSection* cv = nullptr;
    if (!missing) {
      cv = new RawSection(dump);
      cv->D32(MD_CVINFOELF_SIGNATURE);
      for (int b = 0; b < 20; ++b)
        cv->D8(static_cast<uint8_t>((m * 13 + b) & 0xff));
      cv_records.push_back(cv);
      dump.Add(cv);
    }
    auto* module =
        new Module(dump, 0x00400000ULL + m * 0x100000ULL, 0x000f0000,
                   *name, 1262805309, 0, TestVersionInfo(), cv,
                   nullptr);
    modules.push_back(module);
    dump.Add(module);
  }

  dump.Finish();
  std::string contents;
  EXPECT_TRUE(dump.GetContents(&contents));

  for (auto* p : stacks) delete p;
  for (auto* p : contexts) delete p;
  for (auto* p : threads) delete p;
  for (auto* p : names) delete p;
  for (auto* p : cv_records) delete p;
  for (auto* p : modules) delete p;
  return contents;
}

std::string WriteDump(const std::string& dir, const std::string& leaf,
                      const std::string& contents) {
  std::string path = dir + "/" + leaf;
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  out.write(contents.data(), static_cast<std::streamsize>(contents.size()));
  out.close();
  return path;
}

std::string ReadFile(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

std::string TempDir() {
  char tmpl[] = "/tmp/minidump-forensics-XXXXXX";
  char* dir = mkdtemp(tmpl);
  EXPECT_NE(dir, nullptr);
  return dir;
}

// Counts occurrences of |needle| in |haystack|.
int CountOccurrences(const std::string& haystack,
                     const std::string& needle) {
  int count = 0;
  size_t pos = 0;
  while ((pos = haystack.find(needle, pos)) != std::string::npos) {
    ++count;
    pos += needle.size();
  }
  return count;
}

}  // namespace

TEST(ForensicAnalyzer, ModulesThreadsAndException) {
  std::string dir = TempDir();
  // Unique module indices so gap positions are unambiguous.
  std::vector<uint32_t> modules = {3, 1, 4, 2, 5};
  std::vector<uint32_t> missing = {1, 5};
  std::string bytes =
      BuildDump(/*thread_count=*/4, modules, missing,
                /*with_exception=*/true, /*exception_thread=*/2,
                /*exception_code=*/11);
  std::string path = WriteDump(dir, "a.dmp", bytes);

  ForensicAnalyzer analyzer;
  ForensicResult result;
  ASSERT_TRUE(analyzer.Analyze(path, &result));
  EXPECT_TRUE(result.readable);
  EXPECT_EQ(result.module_count, 5u);
  EXPECT_EQ(result.thread_count, 4u);
  ASSERT_TRUE(result.has_exception);
  EXPECT_EQ(result.exception_thread_id, 2002u);
  EXPECT_EQ(result.exception_code, 11u);

  // Gap detection and module order must match the module list order.
  ASSERT_EQ(result.missing_symbol_count, 2u);
  ASSERT_EQ(result.missing_symbols.size(), 2u);
  EXPECT_EQ(result.missing_symbols[0].index, 1u);
  EXPECT_EQ(result.missing_symbols[0].code_file, "lib1.so");
  EXPECT_EQ(result.missing_symbols[0].base_address,
            0x00400000ULL + 0x100000ULL);
  EXPECT_EQ(result.missing_symbols[1].index, 4u);
  EXPECT_EQ(result.missing_symbols[1].code_file, "lib5.so");
}

TEST(ForensicAnalyzer, NoExceptionNoGaps) {
  std::string dir = TempDir();
  std::vector<uint32_t> modules = {7, 8};
  std::string bytes = BuildDump(2, modules, {}, false, 0, 0);
  std::string path = WriteDump(dir, "b.dmp", bytes);

  ForensicAnalyzer analyzer;
  ForensicResult result;
  ASSERT_TRUE(analyzer.Analyze(path, &result));
  EXPECT_EQ(result.module_count, 2u);
  EXPECT_EQ(result.thread_count, 2u);
  EXPECT_FALSE(result.has_exception);
  EXPECT_EQ(result.missing_symbol_count, 0u);
  EXPECT_TRUE(result.missing_symbols.empty());
}

TEST(ForensicAnalyzer, UnreadableInput) {
  std::string dir = TempDir();
  std::string path = WriteDump(dir, "junk.dmp", "not a minidump at all");

  ForensicAnalyzer analyzer;
  ForensicResult result;
  EXPECT_FALSE(analyzer.Analyze(path, &result));
  EXPECT_FALSE(result.readable);
  EXPECT_FALSE(result.error.empty());
}

TEST(ForensicRunner, CompleteRunWritesOneRecordPerInput) {
  std::string dir = TempDir();
  std::vector<std::string> inputs;
  for (int i = 0; i < 5; ++i) {
    std::vector<uint32_t> modules = {0, 1, 2};
    std::vector<uint32_t> missing = {2};
    inputs.push_back(WriteDump(
        dir, "d" + std::to_string(i) + ".dmp",
        BuildDump(3, modules, missing, i == 4, 1, 5)));
  }
  // A non-dump file in the directory must not confuse path-based inputs.
  WriteDump(dir, "notes.txt", "ignore me");

  ForensicOptions options;
  options.report_path = dir + "/report.jsonl";
  options.checkpoint_path = dir + "/cp.json";
  options.batch_size = 2;
  ForensicRunner runner(options);
  EXPECT_EQ(runner.Run(inputs, nullptr), FORENSIC_RUN_COMPLETE);
  EXPECT_EQ(runner.verified_count(), 5u);

  std::string report = ReadFile(options.report_path);
  EXPECT_EQ(CountOccurrences(report, "\n"), 5);
  EXPECT_EQ(CountOccurrences(report, "\"status\":\"ok\""), 5);
  EXPECT_EQ(CountOccurrences(report, "\"missing_count\":1"), 5);
  EXPECT_EQ(CountOccurrences(report, "\"exception\":{"), 1);

  std::string checkpoint = ReadFile(options.checkpoint_path);
  EXPECT_NE(checkpoint.find("\"verified\":5"), std::string::npos);
  EXPECT_NE(checkpoint.find("\"total\":5"), std::string::npos);
}

TEST(ForensicRunner, UnreadableDumpsStillVerify) {
  std::string dir = TempDir();
  std::vector<std::string> inputs;
  inputs.push_back(WriteDump(dir, "good.dmp",
                             BuildDump(1, {0}, {}, false, 0, 0)));
  inputs.push_back(WriteDump(dir, "bad.dmp", "garbage"));

  ForensicOptions options;
  options.report_path = dir + "/report.jsonl";
  options.checkpoint_path = dir + "/cp.json";
  ForensicRunner runner(options);
  EXPECT_EQ(runner.Run(inputs, nullptr), FORENSIC_RUN_COMPLETE);

  std::string report = ReadFile(options.report_path);
  EXPECT_EQ(CountOccurrences(report, "\n"), 2);
  EXPECT_NE(report.find("\"status\":\"unreadable\""), std::string::npos);
}

// Cancellation must land on a batch boundary: everything in the report is
// checkpoint-acknowledged, and a second run resumes at the first unverified
// input without rewriting the prefix.
TEST(ForensicRunner, CancelKeepsVerifiedPrefixAndResumes) {
  std::string dir = TempDir();
  std::vector<std::string> inputs;
  for (int i = 0; i < 10; ++i) {
    inputs.push_back(WriteDump(
        dir, "c" + std::to_string(i) + ".dmp",
        BuildDump(1, {0}, {}, false, 0, 0)));
  }

  ForensicOptions options;
  options.report_path = dir + "/report.jsonl";
  options.checkpoint_path = dir + "/cp.json";
  options.batch_size = 3;  // checkpoints at records 3, 6, 9, 10
  std::atomic<bool> cancel_later{false};

  // Request cancellation once the first flush batch is durable.  The runner
  // observes the flag only between dumps, so the in-flight batch always
  // reaches its checkpoint boundary.
  std::thread watcher([&]() {
    for (int i = 0; i < 500; ++i) {
      struct stat st;
      if (stat(options.checkpoint_path.c_str(), &st) == 0)
        break;
      usleep(1000);
    }
    cancel_later.store(true);
  });
  ForensicRunner first(options);
  EXPECT_EQ(first.Run(inputs, &cancel_later), FORENSIC_RUN_CANCELLED);
  watcher.join();

  uint32_t after_cancel = first.verified_count();
  EXPECT_GT(after_cancel, 0u);
  EXPECT_LT(after_cancel, 10u);
  EXPECT_EQ(after_cancel % options.batch_size, 0u);

  std::string partial_report = ReadFile(options.report_path);
  EXPECT_EQ(CountOccurrences(partial_report, "\n"),
            static_cast<int>(after_cancel));

  // A final run must resume behind the untouched prefix and complete.
  ForensicRunner second(options);
  EXPECT_EQ(second.Run(inputs, nullptr), FORENSIC_RUN_COMPLETE);
  EXPECT_EQ(second.verified_count(), 10u);
  std::string final_report = ReadFile(options.report_path);
  EXPECT_EQ(CountOccurrences(final_report, "\n"), 10);
  // The prefix bytes are bit-identical after resume.
  EXPECT_EQ(final_report.compare(0, partial_report.size(), partial_report),
            0);
}

// A flag already set before the first input produces an empty, clean
// cancellation with no report output.
TEST(ForensicRunner, PreCancelledRunWritesNothing) {
  std::string dir = TempDir();
  std::vector<std::string> inputs;
  for (int i = 0; i < 3; ++i) {
    inputs.push_back(WriteDump(
        dir, "z" + std::to_string(i) + ".dmp",
        BuildDump(1, {0}, {}, false, 0, 0)));
  }

  ForensicOptions options;
  options.report_path = dir + "/report.jsonl";
  options.checkpoint_path = dir + "/cp.json";
  std::atomic<bool> cancelled{true};
  ForensicRunner runner(options);
  EXPECT_EQ(runner.Run(inputs, &cancelled), FORENSIC_RUN_CANCELLED);
  EXPECT_EQ(runner.verified_count(), 0u);

  struct stat st;
  EXPECT_EQ(stat(options.report_path.c_str(), &st), 0);
  EXPECT_EQ(ReadFile(options.report_path), "");
}

// A crash between report flush and checkpoint rename leaves an extra
// unsynchronized tail.  Resume must truncate it and re-verify those inputs.
TEST(ForensicRunner, UnsynchronizedTailIsTruncatedOnResume) {
  std::string dir = TempDir();
  std::vector<std::string> inputs;
  for (int i = 0; i < 6; ++i) {
    inputs.push_back(WriteDump(
        dir, "t" + std::to_string(i) + ".dmp",
        BuildDump(1, {0}, {}, false, 0, 0)));
  }

  ForensicOptions options;
  options.report_path = dir + "/report.jsonl";
  options.checkpoint_path = dir + "/cp.json";
  options.batch_size = 2;
  ForensicRunner runner(options);
  ASSERT_EQ(runner.Run(inputs, nullptr), FORENSIC_RUN_COMPLETE);
  std::string full = ReadFile(options.report_path);

  // Roll the checkpoint back to 4 records while keeping 6 in the report.
  std::string checkpoint = ReadFile(options.checkpoint_path);
  size_t pos = checkpoint.find("\"verified\":6");
  ASSERT_NE(pos, std::string::npos);
  checkpoint.replace(pos, strlen("\"verified\":6"), "\"verified\":4");
  std::ofstream cp(options.checkpoint_path,
                   std::ios::binary | std::ios::trunc);
  cp << checkpoint;
  cp.close();

  ForensicRunner resumed(options);
  EXPECT_EQ(resumed.Run(inputs, nullptr), FORENSIC_RUN_COMPLETE);
  EXPECT_EQ(resumed.verified_count(), 6u);
  std::string after = ReadFile(options.report_path);
  EXPECT_EQ(CountOccurrences(after, "\n"), 6);
  // First four records are exactly the previously verified prefix.
  size_t fourth = std::string::npos;
  size_t start = 0;
  for (int i = 0; i < 4; ++i)
    fourth = full.find('\n', start), start = fourth + 1;
  EXPECT_EQ(after.compare(0, start, full, 0, start), 0);
}

// Truncation inside the verified prefix must be rejected: silently
// re-verifying would produce conclusions with an untrustworthy prefix.
TEST(ForensicRunner, TruncationInsidePrefixIsFatal) {
  std::string dir = TempDir();
  std::vector<std::string> inputs;
  for (int i = 0; i < 4; ++i) {
    inputs.push_back(WriteDump(
        dir, "p" + std::to_string(i) + ".dmp",
        BuildDump(1, {0}, {}, false, 0, 0)));
  }

  ForensicOptions options;
  options.report_path = dir + "/report.jsonl";
  options.checkpoint_path = dir + "/cp.json";
  options.batch_size = 2;
  ForensicRunner runner(options);
  ASSERT_EQ(runner.Run(inputs, nullptr), FORENSIC_RUN_COMPLETE);

  // Checkpoint claims 4 records but the report loses its last full line.
  std::string report = ReadFile(options.report_path);
  size_t last_nl = report.rfind('\n');
  ASSERT_NE(last_nl, std::string::npos);
  std::ofstream truncated(options.report_path,
                          std::ios::binary | std::ios::trunc);
  truncated.write(report.data(),
                  static_cast<std::streamsize>(last_nl - 2));
  truncated.close();

  ForensicRunner broken(options);
  EXPECT_EQ(broken.Run(inputs, nullptr), FORENSIC_RUN_FATAL);
}

// A checkpoint from a different batch (fingerprint mismatch) must not be
// honored.
TEST(ForensicRunner, ForeignCheckpointRejected) {
  std::string dir = TempDir();
  std::vector<std::string> inputs_a;
  std::vector<std::string> inputs_b;
  for (int i = 0; i < 3; ++i) {
    inputs_a.push_back(WriteDump(
        dir, "a" + std::to_string(i) + ".dmp",
        BuildDump(1, {0}, {}, false, 0, 0)));
    inputs_b.push_back(WriteDump(
        dir, "b" + std::to_string(i) + ".dmp",
        BuildDump(1, {1}, {}, false, 0, 0)));
  }

  ForensicOptions options;
  options.report_path = dir + "/report.jsonl";
  options.checkpoint_path = dir + "/cp.json";
  ForensicRunner first(options);
  ASSERT_EQ(first.Run(inputs_a, nullptr), FORENSIC_RUN_COMPLETE);

  ForensicRunner second(options);
  EXPECT_EQ(second.Run(inputs_b, nullptr), FORENSIC_RUN_FATAL);

  // --restart discards prior state and runs the new batch cleanly.
  options.restart = true;
  ForensicRunner third(options);
  EXPECT_EQ(third.Run(inputs_b, nullptr), FORENSIC_RUN_COMPLETE);
  EXPECT_EQ(third.verified_count(), 3u);
  std::string report = ReadFile(options.report_path);
  EXPECT_EQ(CountOccurrences(report, "\n"), 3);
  EXPECT_EQ(report.find("a0.dmp"), std::string::npos);
}

TEST(ForensicRunner, RepeatedResumeIsIdempotent) {
  std::string dir = TempDir();
  std::vector<std::string> inputs;
  for (int i = 0; i < 7; ++i) {
    inputs.push_back(WriteDump(
        dir, "r" + std::to_string(i) + ".dmp",
        BuildDump(2, {0, 1}, {1}, true, 0, 9)));
  }

  ForensicOptions options;
  options.report_path = dir + "/report.jsonl";
  options.checkpoint_path = dir + "/cp.json";
  options.batch_size = 5;
  ForensicRunner one(options);
  ASSERT_EQ(one.Run(inputs, nullptr), FORENSIC_RUN_COMPLETE);
  std::string first_report = ReadFile(options.report_path);

  // Running again against a complete checkpoint does no work and changes
  // nothing.
  ForensicRunner two(options);
  EXPECT_EQ(two.Run(inputs, nullptr), FORENSIC_RUN_COMPLETE);
  EXPECT_EQ(two.verified_count(), 7u);
  EXPECT_EQ(ReadFile(options.report_path), first_report);
}

// A crash between the report flush and the checkpoint rename leaves an
// orphaned report with no checkpoint.  A fresh run must truncate it rather
// than append duplicates.
TEST(ForensicRunner, OrphanedReportWithoutCheckpointIsReplaced) {
  std::string dir = TempDir();
  std::vector<std::string> inputs;
  for (int i = 0; i < 4; ++i) {
    inputs.push_back(WriteDump(
        dir, "o" + std::to_string(i) + ".dmp",
        BuildDump(1, {0}, {}, false, 0, 0)));
  }

  ForensicOptions options;
  options.report_path = dir + "/report.jsonl";
  options.checkpoint_path = dir + "/cp.json";

  // Plant an orphaned report (stale lines) with no checkpoint file.
  std::ofstream orphan(options.report_path,
                       std::ios::binary | std::ios::trunc);
  orphan << "{\"path\":\"stale/leftover.dmp\"}\n"
         << "{\"path\":\"stale/another.dmp\"}\n";
  orphan.close();
  struct stat cp_stat;
  ASSERT_EQ(stat(options.checkpoint_path.c_str(), &cp_stat), -1);

  ForensicRunner runner(options);
  EXPECT_EQ(runner.Run(inputs, nullptr), FORENSIC_RUN_COMPLETE);
  EXPECT_EQ(runner.verified_count(), 4u);

  std::string report = ReadFile(options.report_path);
  EXPECT_EQ(CountOccurrences(report, "\n"), 4);
  EXPECT_EQ(report.find("stale/"), std::string::npos);
  // Every surviving line corresponds to a real input, in order.
  for (uint32_t i = 0; i < inputs.size(); ++i)
    EXPECT_NE(report.find(inputs[i]), std::string::npos);
}

}  // namespace google_breakpad
