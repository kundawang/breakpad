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

// minidump_forensics: Bounded, resumable symbol-gap and exception-thread
// reporting over batches of minidump files.
//
// Each input minidump is analyzed independently and emits one JSON line in
// the report.  Reports are appended and fsynced in small batches and a
// checkpoint records how many leading inputs have been verified, so
// SIGINT/SIGTERM, truncation or restart never invalidate already verified
// conclusions: re-running the same command resumes at the first unverified
// input.

#ifdef HAVE_CONFIG_H
#include <config.h>  // Must come first
#endif

#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <algorithm>
#include <string>
#include <vector>

#include "common/path_helper.h"
#include "google_breakpad/processor/minidump_forensics.h"
#include "processor/logging.h"

namespace {

using google_breakpad::ForensicOptions;
using google_breakpad::ForensicRunner;
using google_breakpad::ForensicRunStatus;

struct CliOptions {
  CliOptions() : batch_size(64), restart(false) {}

  std::vector<std::string> inputs;
  std::string list_file;
  std::string report_path;
  std::string checkpoint_path;
  uint32_t batch_size;
  bool restart;
};

// nftw callback: collect regular files with a .dmp suffix in sorted order.
// nftw itself does not guarantee order, so collected paths are sorted after
// the walk.
std::vector<std::string>* g_walk_output = nullptr;

int CollectDmpCallback(const char* fpath, const struct stat* sb,
                       int typeflag, struct FTW* /*ftwbuf*/) {
  if (typeflag == FTW_F && S_ISREG(sb->st_mode)) {
    const char* dot = strrchr(fpath, '.');
    if (dot && strcmp(dot, ".dmp") == 0)
      g_walk_output->push_back(fpath);
  }
  return 0;
}

bool CollectDirectoryInputs(const std::string& directory,
                            std::vector<std::string>* inputs) {
  g_walk_output = inputs;
  int rc = nftw(directory.c_str(), CollectDmpCallback, 32, FTW_PHYS);
  g_walk_output = nullptr;
  if (rc != 0) {
    BPLOG(ERROR) << "cannot scan directory " << directory;
    return false;
  }
  return true;
}

// Reads one path per line from |list_file| ('#' comments and blank lines are
// ignored) and appends them to |inputs|.
bool ReadListFile(const std::string& list_file,
                  std::vector<std::string>* inputs) {
  FILE* fp = fopen(list_file.c_str(), "r");
  if (!fp) {
    BPLOG(ERROR) << "cannot open input list " << list_file;
    return false;
  }
  char* line = nullptr;
  size_t capacity = 0;
  ssize_t length;
  while ((length = getline(&line, &capacity, fp)) != -1) {
    while (length > 0 &&
           (line[length - 1] == '\n' || line[length - 1] == '\r'))
      line[--length] = '\0';
    size_t first = 0;
    while (first < static_cast<size_t>(length) &&
           (line[first] == ' ' || line[first] == '\t'))
      ++first;
    if (first == static_cast<size_t>(length) || line[first] == '#')
      continue;
    inputs->push_back(line + first);
  }
  free(line);
  fclose(fp);
  return true;
}

void Usage(int argc, char* argv[], bool error) {
  FILE* fp = error ? stderr : stdout;
  fprintf(fp,
          "Usage: %s [options...] <minidump|directory>...\n"
          "Produce a bounded, resumable symbol-gap report over minidumps.\n"
          "\n"
          "Options:\n"
          "  -o <file>   JSON-lines report path (required)\n"
          "  -c <file>   checkpoint path (default: <report>.checkpoint)\n"
          "  -f <file>   read additional input paths, one per line\n"
          "  -b <n>      records per durable flush batch (default 64)\n"
          "  -r          restart from the first input, ignoring prior state\n"
          "  -h          show this help\n"
          "\n"
          "Directories are scanned recursively for *.dmp files.  Exit codes:\n"
          "  0 complete, 2 cancelled (resumable), 3 fatal local error.\n",
          google_breakpad::BaseName(argv[0]).c_str());
}

bool SetupOptions(int argc, char* argv[], CliOptions* cli) {
  int ch;
  while ((ch = getopt(argc, argv, "o:c:f:b:rh")) != -1) {
    switch (ch) {
      case 'o':
        cli->report_path = optarg;
        break;
      case 'c':
        cli->checkpoint_path = optarg;
        break;
      case 'f':
        cli->list_file = optarg;
        break;
      case 'b': {
        char* end = nullptr;
        long value = strtol(optarg, &end, 10);
        if (end == optarg || *end != '\0' || value <= 0 || value > 1000000) {
          fprintf(stderr, "invalid batch size: %s\n", optarg);
          return false;
        }
        cli->batch_size = static_cast<uint32_t>(value);
        break;
      }
      case 'r':
        cli->restart = true;
        break;
      case 'h':
        Usage(argc, argv, false);
        exit(0);
      default:
        Usage(argc, argv, true);
        return false;
    }
  }

  if (cli->report_path.empty()) {
    fprintf(stderr, "a report path (-o) is required\n");
    return false;
  }
  if (cli->checkpoint_path.empty())
    cli->checkpoint_path = cli->report_path + ".checkpoint";

  for (int i = optind; i < argc; ++i)
    cli->inputs.push_back(argv[i]);
  if (!cli->list_file.empty() &&
      !ReadListFile(cli->list_file, &cli->inputs))
    return false;

  // Expand directories once, up front, so the input order is fixed and
  // identical across resume invocations.
  std::vector<std::string> expanded;
  for (const std::string& input : cli->inputs) {
    struct stat sb;
    if (stat(input.c_str(), &sb) != 0) {
      BPLOG(ERROR) << "input does not exist: " << input;
      return false;
    }
    if (S_ISDIR(sb.st_mode)) {
      if (!CollectDirectoryInputs(input, &expanded))
        return false;
    } else {
      expanded.push_back(input);
    }
  }
  std::sort(expanded.begin(), expanded.end());
  expanded.erase(std::unique(expanded.begin(), expanded.end()),
                 expanded.end());
  cli->inputs.swap(expanded);

  if (cli->inputs.empty()) {
    fprintf(stderr, "no input minidumps\n");
    return false;
  }
  return true;
}

}  // namespace

int main(int argc, char* argv[]) {
  BPLOG_INIT(&argc, &argv);

  CliOptions cli;
  if (!SetupOptions(argc, argv, &cli))
    return 3;

  ForensicOptions options;
  options.report_path = cli.report_path;
  options.checkpoint_path = cli.checkpoint_path;
  options.batch_size = cli.batch_size;
  options.restart = cli.restart;

  ForensicRunner runner(options);
  if (!ForensicRunner::InstallSignalHandlers())
    return 3;

  ForensicRunStatus status = runner.Run(cli.inputs, nullptr);

  fprintf(stderr,
          "minidump_forensics: %u/%zu verified; report=%s checkpoint=%s\n",
          runner.verified_count(), cli.inputs.size(),
          cli.report_path.c_str(), cli.checkpoint_path.c_str());
  return static_cast<int>(status);
}
