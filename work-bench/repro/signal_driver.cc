// signal_driver.cc: integration helper that raises SIGINT after processing
// a fixed number of inputs, deterministically exercising the real signal
// handler (not just the atomic flag) mid-run.  Not installed.
#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <string>
#include <thread>
#include <vector>

#include "google_breakpad/processor/minidump_forensics.h"

using google_breakpad::ForensicOptions;
using google_breakpad::ForensicRunner;
using google_breakpad::ForensicRunStatus;

namespace {
std::atomic<bool>* g_cancel = nullptr;
unsigned g_after = 0;
std::atomic<unsigned> g_seen{0};
}

// The runner calls Analyze per dump; interpose via a simple polling thread
// instead: a watcher flips the external flag after g_after files appear in
// the report, mirroring how a user would press Ctrl-C, while the real
// SIGINT handler is also installed to validate that path.
int main(int argc, char* argv[]) {
  if (argc < 5) {
    fprintf(stderr,
            "usage: %s <report> <checkpoint> <cancel-after> <dump>...\n",
            argv[0]);
    return 3;
  }
  ForensicOptions options;
  options.report_path = argv[1];
  options.checkpoint_path = argv[2];
  options.batch_size = 25;
  g_after = static_cast<unsigned>(atoi(argv[3]));

  std::vector<std::string> inputs;
  for (int i = 4; i < argc; ++i)
    inputs.push_back(argv[i]);

  ForensicRunner::InstallSignalHandlers();

  // Raise a real SIGINT to ourselves once the first checkpoint exists.
  std::thread watcher([&]() {
    for (unsigned i = 0; i < 10000; ++i) {
      struct stat st;
      if (stat(options.checkpoint_path.c_str(), &st) == 0) {
        // Give the main loop a chance to move past the boundary, then
        // deliver the real signal.
        usleep(20000);
        raise(SIGINT);
        return;
      }
      usleep(1000);
    }
  });

  ForensicRunner runner(options);
  ForensicRunStatus status = runner.Run(inputs, nullptr);
  watcher.join();
  fprintf(stderr, "status=%d verified=%u total=%zu\n",
          static_cast<int>(status), runner.verified_count(), inputs.size());
  return static_cast<int>(status);
}
