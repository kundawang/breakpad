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

// minidump_forensics.h: Bounded, resumable forensic analysis of batches of
// minidump files.
//
// ForensicAnalyzer extracts exactly the data needed for a symbol-gap report
// (modules and their debug identifiers, thread counts, the exception thread)
// from one minidump at a time.  It never retains data from previously
// analyzed dumps, so its working set is bounded by the largest single dump
// rather than by the size of the batch.
//
// ForensicRunner drives a batch of input paths in a fixed order, appends one
// self-contained JSON line per verified dump to a report, and atomically
// maintains a checkpoint.  On cancellation (SIGINT/SIGTERM), truncation or
// restart, every record already acknowledged by the checkpoint remains
// valid and the run resumes at the first unverified position.

#ifndef PROCESSOR_MINIDUMP_FORENSICS_H_
#define PROCESSOR_MINIDUMP_FORENSICS_H_

#include <stdint.h>

#include <atomic>
#include <string>
#include <vector>

namespace google_breakpad {

// One module entry that could not be matched against a symbol file: the
// module carries no usable debug identifier.
struct MissingSymbol {
  std::string code_file;
  std::string debug_file;
  uint64_t base_address;
  uint32_t size;
  // Zero-based position of the module in the minidump module list, which
  // preserves the on-disk module order.
  uint32_t index;
};

// The verified result for a single minidump.
struct ForensicResult {
  ForensicResult()
      : readable(false),
        module_count(0),
        missing_symbol_count(0),
        thread_count(0),
        has_exception(false),
        exception_thread_id(0),
        exception_code(0) {}

  // False when the file cannot be opened or parsed as a minidump.  Such an
  // input still produces a report record with "status":"unreadable".
  bool readable;
  std::string error;

  // Modules, in the exact order of the minidump module list stream.
  uint32_t module_count;
  std::vector<MissingSymbol> missing_symbols;
  uint32_t missing_symbol_count;

  // Threads, in the exact order of the thread list stream.
  uint32_t thread_count;

  // Exception stream, when present.
  bool has_exception;
  uint32_t exception_thread_id;
  uint32_t exception_code;

  // Processor/OS description, empty when unavailable.
  std::string os;
  std::string cpu;
};

// Options governing a batch run.
struct ForensicOptions {
  ForensicOptions()
      : report_path(),
        checkpoint_path(),
        batch_size(64),
        resume(true),
        restart(false) {}

  // Path of the JSON-lines report (one JSON object per line).
  std::string report_path;
  // Path of the checkpoint file (a single JSON object).
  std::string checkpoint_path;
  // Flush the report and rewrite the checkpoint every this many records.
  uint32_t batch_size;
  // Honor an existing checkpoint and resume behind its verified prefix.
  bool resume;
  // Ignore any existing checkpoint/report and start from the first input.
  bool restart;
};

// Outcome of a batch run, suitable for deriving a process exit code.
enum ForensicRunStatus {
  // Every input was verified and acknowledged.
  FORENSIC_RUN_COMPLETE = 0,
  // The run stopped at a cancellation boundary; the verified prefix is
  // durable and a later invocation resumes behind it.
  FORENSIC_RUN_CANCELLED = 2,
  // The report/checkpoint could not be written, or another fatal local
  // failure occurred.  Already-verified records are left intact.
  FORENSIC_RUN_FATAL = 3,
};

// Stateless single-dump analyzer.  All extracted data is returned by value
// in |result|; nothing is cached on the object between calls.
class ForensicAnalyzer {
 public:
  ForensicAnalyzer() = default;

  // Analyze the minidump at |path|.  Returns true when the file is a
  // readable minidump (even if it contains missing symbols), false
  // otherwise.  On failure |result.error| carries a human-readable reason
  // and |result.readable| is false.
  bool Analyze(const std::string& path, ForensicResult* result) const;
};

// Drives ordered, bounded, resumable batch analysis.
class ForensicRunner {
 public:
  explicit ForensicRunner(const ForensicOptions& options);

  // Installs SIGINT/SIGTERM handlers that request cancellation through a
  // self-pipe.  Safe to call once per process.  Returns false on failure.
  static bool InstallSignalHandlers();

  // Analyzes |inputs| in order.  Paths are processed exactly once; the
  // verified prefix recorded in the checkpoint is skipped when resuming.
  // |cancelled|, when non-null, is observed between every input so callers
  // (and tests) can drive cancellation without signals.
  ForensicRunStatus Run(const std::vector<std::string>& inputs,
                        const std::atomic<bool>* cancelled);

  // Number of report records acknowledged by the checkpoint in the last
  // Run() invocation.
  uint32_t verified_count() const { return verified_count_; }

 private:
  ForensicOptions options_;
  uint32_t verified_count_;
};

}  // namespace google_breakpad

#endif  // PROCESSOR_MINIDUMP_FORENSICS_H_
