#include "llmfw/setup_process.hpp"

#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <stdexcept>

extern char** environ;

namespace llmfw::setup {

int runToolStatus(const std::filesystem::path& tool, const std::vector<std::string>& args, ToolOutput output) {
  std::string program = tool.string();
  std::vector<std::string> owned(args);
  std::vector<char*> argv{program.data()};
  for (std::string& arg : owned) {
    argv.push_back(arg.data());
  }
  argv.push_back(nullptr);

  posix_spawn_file_actions_t actions;
  ::posix_spawn_file_actions_init(&actions);
  if (output == ToolOutput::kDiscard) {
    ::posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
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

void runTool(const std::filesystem::path& tool, const std::vector<std::string>& args, ToolOutput output) {
  const int status = runToolStatus(tool, args, output);
  if (status != 0) {
    throw std::runtime_error(tool.string() + (args.empty() ? "" : " " + args.front()) + " exited with " +
                             std::to_string(status));
  }
}

}  // namespace llmfw::setup
