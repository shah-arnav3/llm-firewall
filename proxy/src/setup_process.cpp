#include "llmfw/setup_process.hpp"

#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <string>
#include <thread>

extern char** environ;

namespace llmfw::setup {

namespace {

/// Spawns the tool with the given stdout (a file descriptor, or -1 to share ours or use
/// /dev/null per `output`) and waits for it. @return its exit status.
int spawnAndWait(const std::filesystem::path& tool, const std::vector<std::string>& args, ToolOutput output, int out_fd) {
  std::string program = tool.string();
  std::vector<std::string> owned(args);
  std::vector<char*> argv{program.data()};
  for (std::string& arg : owned) {
    argv.push_back(arg.data());
  }
  argv.push_back(nullptr);

  posix_spawn_file_actions_t actions;
  ::posix_spawn_file_actions_init(&actions);
  if (out_fd >= 0) {
    ::posix_spawn_file_actions_adddup2(&actions, out_fd, STDOUT_FILENO);
  } else if (output == ToolOutput::kDiscard) {
    ::posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
  }
  if (output == ToolOutput::kDiscard) {
    ::posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
  }
  pid_t pid = 0;
  const int spawned = ::posix_spawn(&pid, program.c_str(), &actions, nullptr, argv.data(), environ);
  ::posix_spawn_file_actions_destroy(&actions);
  if (spawned != 0) {
    throw std::runtime_error("cannot run " + program + ": " + std::strerror(spawned));
  }
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) {
      throw std::runtime_error("cannot wait for " + program + ": " + std::strerror(errno));
    }
  }
  if (!WIFEXITED(status)) {
    throw std::runtime_error(program + " was killed by signal " + std::to_string(WTERMSIG(status)));
  }
  return WEXITSTATUS(status);
}

std::string failure(const std::filesystem::path& tool, const std::vector<std::string>& args, int status) {
  return tool.string() + (args.empty() ? "" : " " + args.front()) + " exited with " + std::to_string(status);
}

}  // namespace

int runToolStatus(const std::filesystem::path& tool, const std::vector<std::string>& args, ToolOutput output) {
  return spawnAndWait(tool, args, output, -1);
}

void runTool(const std::filesystem::path& tool, const std::vector<std::string>& args, ToolOutput output) {
  const int status = runToolStatus(tool, args, output);
  if (status != 0) {
    throw std::runtime_error(failure(tool, args, status));
  }
}

std::string runToolOutput(const std::filesystem::path& tool, const std::vector<std::string>& args) {
  int fds[2];
  if (::pipe(fds) != 0) {
    throw std::runtime_error(std::string("cannot create a pipe: ") + std::strerror(errno));
  }
  // The reader must drain the pipe while the tool runs, or a large output would block it.
  std::string out;
  int status = 0;
  std::thread reader([&out, fd = fds[0]] {
    char buf[4096];
    for (ssize_t n; (n = ::read(fd, buf, sizeof buf)) != 0;) {
      if (n > 0) {
        out.append(buf, static_cast<std::size_t>(n));
      } else if (errno != EINTR) {
        break;
      }
    }
  });
  try {
    status = spawnAndWait(tool, args, ToolOutput::kShared, fds[1]);
  } catch (...) {
    ::close(fds[1]);
    reader.join();
    ::close(fds[0]);
    throw;
  }
  ::close(fds[1]);
  reader.join();
  ::close(fds[0]);
  if (status != 0) {
    throw std::runtime_error(failure(tool, args, status));
  }
  while (!out.empty() && out.back() == '\n') {
    out.pop_back();
  }
  return out;
}

}  // namespace llmfw::setup
