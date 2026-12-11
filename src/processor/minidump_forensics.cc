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

// See google_breakpad/processor/minidump_forensics.h.

#ifdef HAVE_CONFIG_H
#include <config.h>  // Must come first
#endif

#include "google_breakpad/processor/minidump_forensics.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <string>

#include "google_breakpad/processor/minidump.h"
#include "processor/logging.h"

namespace google_breakpad {

namespace {

// ---------------------------------------------------------------------------
// Minimal JSON helpers (the report format is fully controlled by this file).
// ---------------------------------------------------------------------------

// Appends |value| to |out| as a quoted, escaped JSON string.
void AppendJsonString(std::string* out, const std::string& value) {
  out->push_back('"');
  for (char raw : value) {
    unsigned char c = static_cast<unsigned char>(raw);
    switch (c) {
      case '"':
        out->append("\\\"");
        break;
      case '\\':
        out->append("\\\\");
        break;
      case '\b':
        out->append("\\b");
        break;
      case '\f':
        out->append("\\f");
        break;
      case '\n':
        out->append("\\n");
        break;
      case '\r':
        out->append("\\r");
        break;
      case '\t':
        out->append("\\t");
        break;
      default:
        if (c < 0x20) {
          char buf[7];
          snprintf(buf, sizeof(buf), "\\u%04x", c);
          out->append(buf);
        } else {
          out->push_back(static_cast<char>(c));
        }
    }
  }
  out->push_back('"');
}

// Appends |value| as a quoted hexadecimal string such as "0x7f00".
void AppendJsonHex(std::string* out, uint64_t value) {
  char buf[19];
  snprintf(buf, sizeof(buf), "\"0x%llx\"",
           static_cast<unsigned long long>(value));
  out->append(buf);
}

// Extracts the string value of the first occurrence of "\"key\"" from a JSON
// line produced by this tool.  Returns false if the key is absent or the
// value cannot be decoded.  Only used to validate resumed prefixes.
bool ExtractJsonString(const std::string& line, const char* key,
                       std::string* value) {
  std::string pattern = std::string("\"") + key + "\":";
  size_t pos = line.find(pattern);
  if (pos == std::string::npos)
    return false;
  pos += pattern.size();
  if (pos >= line.size() || line[pos] != '"')
    return false;
  ++pos;
  value->clear();
  while (pos < line.size() && line[pos] != '"') {
    if (line[pos] == '\\') {
      if (pos + 1 >= line.size())
        return false;
      char next = line[pos + 1];
      switch (next) {
        case '"':
        case '\\':
        case '/':
          value->push_back(next);
          break;
        case 'b':
          value->push_back('\b');
          break;
        case 'f':
          value->push_back('\f');
          break;
        case 'n':
          value->push_back('\n');
          break;
        case 'r':
          value->push_back('\r');
          break;
        case 't':
          value->push_back('\t');
          break;
        case 'u': {
          if (pos + 5 >= line.size())
            return false;
          unsigned int code = 0;
          for (int i = 0; i < 4; ++i) {
            char h = line[pos + 2 + i];
            code <<= 4;
            if (h >= '0' && h <= '9')
              code |= h - '0';
            else if (h >= 'a' && h <= 'f')
              code |= h - 'a' + 10;
            else if (h >= 'A' && h <= 'F')
              code |= h - 'A' + 10;
            else
              return false;
          }
          // Encode the code point as UTF-8 (BMP only, sufficient for paths).
          if (code < 0x80) {
            value->push_back(static_cast<char>(code));
          } else if (code < 0x800) {
            value->push_back(static_cast<char>(0xc0 | (code >> 6)));
            value->push_back(static_cast<char>(0x80 | (code & 0x3f)));
          } else {
            value->push_back(static_cast<char>(0xe0 | (code >> 12)));
            value->push_back(
                static_cast<char>(0x80 | ((code >> 6) & 0x3f)));
            value->push_back(static_cast<char>(0x80 | (code & 0x3f)));
          }
          pos += 4;
          break;
        }
        default:
          return false;
      }
      pos += 2;
    } else {
      value->push_back(line[pos]);
      ++pos;
    }
  }
  return pos < line.size();
}

// FNV-1a 64-bit fingerprint of a list of inputs, used to detect that a
// checkpoint belongs to a different batch before position-based resume.
uint64_t FingerprintInputs(const std::vector<std::string>& inputs) {
  uint64_t hash = 1469598103934665603ULL;
  for (const std::string& input : inputs) {
    for (char c : input) {
      hash ^= static_cast<unsigned char>(c);
      hash *= 1099511628211ULL;
    }
    hash ^= 0;  // separator so that ["ab","c"] differs from ["a","bc"]
    hash *= 1099511628211ULL;
  }
  return hash;
}

// ---------------------------------------------------------------------------
// Signal handling.  The handler performs one async-signal-safe operation -
// setting an atomic flag.  The main loop observes the flag only between
// dumps, so a signal can never interrupt a partially-written record or land
// inside a checkpoint update.
// ---------------------------------------------------------------------------

std::atomic<bool> g_cancel_requested{false};

void CancelSignalHandler(int /*signum*/) {
  g_cancel_requested.store(true, std::memory_order_relaxed);
}

// fsync of the directory entry for |path|'s parent, best effort.
void SyncParentDirectory(const std::string& path) {
  size_t slash = path.find_last_of('/');
  std::string dir = slash == std::string::npos ? std::string(".")
                                               : path.substr(0, slash);
  int fd = open(dir.c_str(), O_RDONLY | O_DIRECTORY);
  if (fd >= 0) {
    fsync(fd);
    close(fd);
  }
}

// Rewrites |checkpoint_path| atomically (tmp file + fsync + rename).
bool WriteCheckpoint(const std::string& checkpoint_path, uint32_t verified,
                     uint64_t fingerprint, uint32_t total) {
  std::string tmp = checkpoint_path + ".tmp";
  int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) {
    BPLOG(ERROR) << "cannot open checkpoint " << tmp << ": "
                 << strerror(errno);
    return false;
  }
  char buf[256];
  int n = snprintf(
      buf, sizeof(buf),
      "{\"version\":1,\"verified\":%u,\"total\":%u,\"fingerprint\":\"0x%llx\"}\n",
      verified, total, static_cast<unsigned long long>(fingerprint));
  if (n < 0 || write(fd, buf, n) != n || fsync(fd) != 0) {
    BPLOG(ERROR) << "cannot write checkpoint " << tmp << ": "
                 << strerror(errno);
    close(fd);
    unlink(tmp.c_str());
    return false;
  }
  close(fd);
  if (rename(tmp.c_str(), checkpoint_path.c_str()) != 0) {
    BPLOG(ERROR) << "cannot publish checkpoint " << checkpoint_path << ": "
                 << strerror(errno);
    unlink(tmp.c_str());
    return false;
  }
  SyncParentDirectory(checkpoint_path);
  return true;
}

// Reads a whole file.  Checkpoint files are a single short line; this is
// bounded by the checkpoint size, never by the report.
bool ReadSmallFile(const std::string& path, std::string* contents) {
  FILE* fp = fopen(path.c_str(), "rb");
  if (!fp)
    return false;
  char buf[512];
  size_t n;
  while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) {
    if (contents->size() + n > 1 << 20) {  // 1 MiB sanity ceiling
      fclose(fp);
      return false;
    }
    contents->append(buf, n);
  }
  bool ok = ferror(fp) == 0;
  fclose(fp);
  return ok;
}

// Parses an unsigned decimal field from the checkpoint JSON.
bool ExtractUint(const std::string& json, const char* key, uint64_t* value) {
  std::string pattern = std::string("\"") + key + "\":";
  size_t pos = json.find(pattern);
  if (pos == std::string::npos)
    return false;
  pos += pattern.size();
  uint64_t result = 0;
  bool any = false;
  while (pos < json.size() && json[pos] >= '0' && json[pos] <= '9') {
    result = result * 10 + (json[pos] - '0');
    any = true;
    ++pos;
  }
  if (!any)
    return false;
  *value = result;
  return true;
}

// Parses a quoted hexadecimal field (such as "0x123abc") from the
// checkpoint JSON.
bool ExtractHex(const std::string& json, const char* key, uint64_t* value) {
  std::string pattern = std::string("\"") + key + "\":";
  size_t pos = json.find(pattern);
  if (pos == std::string::npos)
    return false;
  pos += pattern.size();
  if (pos + 1 >= json.size() || json[pos] != '"' ||
      json[pos + 1] != '0' ||
      (json[pos + 2] != 'x' && json[pos + 2] != 'X'))
    return false;
  pos += 3;
  uint64_t result = 0;
  bool any = false;
  while (pos < json.size() && json[pos] != '"') {
    char h = json[pos++];
    result <<= 4;
    if (h >= '0' && h <= '9')
      result |= h - '0';
    else if (h >= 'a' && h <= 'f')
      result |= h - 'a' + 10;
    else if (h >= 'A' && h <= 'F')
      result |= h - 'A' + 10;
    else
      return false;
    any = true;
  }
  if (!any)
    return false;
  *value = result;
  return true;
}

// Serializes one verified result as a single JSON line (no embedded newline).
std::string SerializeRecord(const std::string& path,
                            const ForensicResult& result) {
  std::string line;
  line.push_back('{');
  line += "\"path\":";
  AppendJsonString(&line, path);
  if (!result.readable) {
    line += ",\"status\":\"unreadable\",\"error\":";
    AppendJsonString(&line, result.error);
    line += "}\n";
    return line;
  }
  line += ",\"status\":\"ok\"";
  line += ",\"os\":";
  AppendJsonString(&line, result.os);
  line += ",\"cpu\":";
  AppendJsonString(&line, result.cpu);
  line += ",\"modules\":";
  line += std::to_string(result.module_count);
  line += ",\"threads\":";
  line += std::to_string(result.thread_count);
  if (result.has_exception) {
    line += ",\"exception\":{\"thread_id\":";
    line += std::to_string(result.exception_thread_id);
    line += ",\"code\":";
    AppendJsonHex(&line, result.exception_code);
    line += "}";
  } else {
    line += ",\"exception\":null";
  }
  line += ",\"missing_count\":";
  line += std::to_string(result.missing_symbol_count);
  line += ",\"missing_symbols\":[";
  for (size_t i = 0; i < result.missing_symbols.size(); ++i) {
    const MissingSymbol& gap = result.missing_symbols[i];
    if (i)
      line.push_back(',');
    line += "{\"index\":";
    line += std::to_string(gap.index);
    line += ",\"code_file\":";
    AppendJsonString(&line, gap.code_file);
    line += ",\"debug_file\":";
    AppendJsonString(&line, gap.debug_file);
    line += ",\"base\":";
    AppendJsonHex(&line, gap.base_address);
    line += ",\"size\":";
    line += std::to_string(gap.size);
    line += "}";
  }
  line += "]}\n";
  return line;
}

}  // namespace

// ---------------------------------------------------------------------------
// ForensicAnalyzer
// ---------------------------------------------------------------------------

bool ForensicAnalyzer::Analyze(const std::string& path,
                               ForensicResult* result) const {
  *result = ForensicResult();

  Minidump minidump(path);
  if (!minidump.Read()) {
    result->error = "minidump.Read() failed";
    return false;
  }

  MinidumpSystemInfo* system_info = minidump.GetSystemInfo();
  if (system_info) {
    result->os = system_info->GetOS();
    result->cpu = system_info->GetCPU();
  }

  MinidumpModuleList* module_list = minidump.GetModuleList();
  if (!module_list) {
    result->error = "minidump.GetModuleList() failed";
    return false;
  }
  result->module_count = module_list->module_count();
  for (unsigned int i = 0; i < module_list->module_count(); ++i) {
    const MinidumpModule* module = module_list->GetModuleAtIndex(i);
    if (!module) {
      result->error = "GetModuleAtIndex failed";
      return false;
    }
    // A module without a usable debug identifier cannot be matched against
    // a symbol file: that is the symbol gap this report exists to surface.
    std::string debug_identifier = module->debug_identifier();
    if (debug_identifier.empty()) {
      MissingSymbol gap;
      gap.index = i;
      gap.code_file = module->code_file();
      gap.debug_file = module->debug_file();
      gap.base_address = module->base_address();
      gap.size = static_cast<uint32_t>(module->size());
      result->missing_symbols.push_back(gap);
    }
  }
  result->missing_symbol_count =
      static_cast<uint32_t>(result->missing_symbols.size());

  MinidumpThreadList* thread_list = minidump.GetThreadList();
  if (!thread_list) {
    result->error = "minidump.GetThreadList() failed";
    return false;
  }
  result->thread_count = thread_list->thread_count();

  MinidumpException* exception = minidump.GetException();
  if (exception && exception->exception()) {
    result->has_exception = true;
    uint32_t thread_id = 0;
    if (exception->GetThreadID(&thread_id))
      result->exception_thread_id = thread_id;
    result->exception_code =
        exception->exception()->exception_record.exception_code;
  }

  result->readable = true;
  return true;
}

// ---------------------------------------------------------------------------
// ForensicRunner
// ---------------------------------------------------------------------------

ForensicRunner::ForensicRunner(const ForensicOptions& options)
    : options_(options), verified_count_(0) {}

// static
bool ForensicRunner::InstallSignalHandlers() {
  struct sigaction action;
  memset(&action, 0, sizeof(action));
  action.sa_handler = CancelSignalHandler;
  sigemptyset(&action.sa_mask);
  // No SA_RESTART: interrupted syscalls return so the loop can observe the
  // cancellation flag promptly.
  action.sa_flags = 0;
  if (sigaction(SIGINT, &action, nullptr) != 0 ||
      sigaction(SIGTERM, &action, nullptr) != 0) {
    BPLOG(ERROR) << "sigaction() failed: " << strerror(errno);
    return false;
  }
  return true;
}

ForensicRunStatus ForensicRunner::Run(
    const std::vector<std::string>& inputs,
    const std::atomic<bool>* cancelled) {
  const uint64_t fingerprint = FingerprintInputs(inputs);
  uint32_t start = 0;

  struct stat checkpoint_stat;
  bool checkpoint_present =
      stat(options_.checkpoint_path.c_str(), &checkpoint_stat) == 0;

  if (options_.restart) {
    unlink(options_.checkpoint_path.c_str());
    unlink((options_.checkpoint_path + ".tmp").c_str());
    unlink(options_.report_path.c_str());
  } else if (checkpoint_present) {
    std::string checkpoint;
    uint64_t saved_verified = 0;
    uint64_t saved_fingerprint = 0;
    if (!ReadSmallFile(options_.checkpoint_path, &checkpoint) ||
        !ExtractUint(checkpoint, "verified", &saved_verified) ||
        !ExtractHex(checkpoint, "fingerprint", &saved_fingerprint) ||
        saved_verified > inputs.size() ||
        saved_fingerprint != fingerprint) {
      BPLOG(ERROR) << "checkpoint " << options_.checkpoint_path
                   << " does not match this batch; rerun with --restart";
      return FORENSIC_RUN_FATAL;
    }
    start = static_cast<uint32_t>(saved_verified);

    // Validate the verified prefix in the report and locate its exact end.
    // Truncation beyond the prefix (a partial or unsynchronized tail) is
    // repaired; truncation inside the prefix is fatal, never silently
    // re-verified.
    FILE* report = fopen(options_.report_path.c_str(), "rb+");
    if (!report) {
      BPLOG(ERROR) << "cannot open existing report " << options_.report_path
                   << ": " << strerror(errno);
      return FORENSIC_RUN_FATAL;
    }
    uint32_t complete_lines = 0;
    long prefix_end = 0;
    bool line_complete = false;
    int ch;
    while (complete_lines < start && (ch = fgetc(report)) != EOF) {
      // Cheap structural check: every verified line begins with '{'.
      if (!line_complete && ch != '{') {
        BPLOG(ERROR) << "report " << options_.report_path
                     << " contains a malformed verified record at line "
                     << complete_lines;
        fclose(report);
        return FORENSIC_RUN_FATAL;
      }
      line_complete = true;
      if (ch == '\n') {
        ++complete_lines;
        prefix_end = ftell(report);
        line_complete = false;
      }
    }
    if (complete_lines != start) {
      BPLOG(ERROR) << "report " << options_.report_path
                   << " is truncated inside the verified prefix ("
                   << complete_lines << "/" << start << " records)";
      fclose(report);
      return FORENSIC_RUN_FATAL;
    }
    // Validate that each prefixed record still names the same input, so a
    // reordered or replaced batch cannot resume on wrong conclusions.
    long scan_end = prefix_end;
    rewind(report);
    for (uint32_t i = 0; i < start; ++i) {
      std::string line;
      int c;
      while ((c = fgetc(report)) != EOF && c != '\n')
        line.push_back(static_cast<char>(c));
      std::string saved_path;
      if (!ExtractJsonString(line, "path", &saved_path) ||
          saved_path != inputs[i]) {
        BPLOG(ERROR) << "verified prefix mismatch at record " << i
                     << "; rerun with --restart";
        fclose(report);
        return FORENSIC_RUN_FATAL;
      }
    }
    // Drop any unsynchronized tail (crash between report flush and
    // checkpoint rename, or a partially-written final line).
    if (fseek(report, 0, SEEK_END) != 0) {
      fclose(report);
      return FORENSIC_RUN_FATAL;
    }
    if (ftell(report) > scan_end) {
      if (ftruncate(fileno(report), scan_end) != 0) {
        BPLOG(ERROR) << "cannot trim unsynchronized tail from "
                     << options_.report_path << ": " << strerror(errno);
        fclose(report);
        return FORENSIC_RUN_FATAL;
      }
    }
    fclose(report);
  }

  // When resuming (start > 0) the prefix was validated and any
  // unsynchronized tail trimmed above, so append after it.  When no record
  // is checkpoint-verified yet, truncate: this discards an orphaned report
  // left by a crash between the report flush and the checkpoint rename,
  // which otherwise would be re-verified into a duplicated, untrustworthy
  // prefix.
  FILE* report = fopen(options_.report_path.c_str(),
                       start == 0 ? "wb" : "ab");
  if (!report) {
    BPLOG(ERROR) << "cannot open report " << options_.report_path << ": "
                 << strerror(errno);
    return FORENSIC_RUN_FATAL;
  }

  verified_count_ = start;
  uint32_t since_flush = 0;
  ForensicAnalyzer analyzer;
  ForensicRunStatus status = FORENSIC_RUN_COMPLETE;

  for (uint32_t i = start; i < inputs.size(); ++i) {
    if ((cancelled && cancelled->load(std::memory_order_relaxed)) ||
        g_cancel_requested.load(std::memory_order_relaxed)) {
      status = FORENSIC_RUN_CANCELLED;
      break;
    }

    const std::string& path = inputs[i];
    ForensicResult result;
    analyzer.Analyze(path, &result);  // false => unreadable record, not fatal
    std::string line = SerializeRecord(path, result);
    if (fwrite(line.data(), 1, line.size(), report) != line.size()) {
      BPLOG(ERROR) << "cannot write report " << options_.report_path << ": "
                   << strerror(errno);
      status = FORENSIC_RUN_FATAL;
      break;
    }
    ++verified_count_;
    ++since_flush;

    if (since_flush >= options_.batch_size || i + 1 == inputs.size()) {
      // Durability order: flush and sync the report first, then publish the
      // checkpoint.  A checkpoint never acknowledges a record that is not
      // already on disk, which is what makes the prefix trustworthy.
      fflush(report);
      fsync(fileno(report));
      if (!WriteCheckpoint(options_.checkpoint_path, verified_count_,
                           fingerprint,
                           static_cast<uint32_t>(inputs.size()))) {
        status = FORENSIC_RUN_FATAL;
        break;
      }
      since_flush = 0;
    }
  }

  fflush(report);
  fsync(fileno(report));
  fclose(report);
  return status;
}

}  // namespace google_breakpad
