#pragma once
// Running Apple's command-line tools (security, launchctl, plutil) from llmfw-setup.

#include <filesystem>
#include <string>
#include <vector>

namespace llmfw::setup {

/// How a tool's output is handled.
enum class ToolOutput {
  kShared,   ///< Shares this process's stdout and stderr, so its messages reach the user.
  kDiscard,  ///< Goes to /dev/null, for tools run only for their exit status.
};

/// Runs `tool` with `args` through posix_spawn, never a shell, and waits for it.
/// @return its exit status.
/// @throws std::runtime_error if it cannot be started or waited for, or if a signal
///         killed it.
int runToolStatus(const std::filesystem::path& tool, const std::vector<std::string>& args,
                  ToolOutput output = ToolOutput::kShared);

/// As runToolStatus, but an exit status other than 0 is an error.
/// @throws std::runtime_error naming the tool, its first argument and the status.
void runTool(const std::filesystem::path& tool, const std::vector<std::string>& args,
             ToolOutput output = ToolOutput::kShared);

/// As runTool, but returns what the tool wrote to stdout, with trailing newlines
/// removed. Its stderr is shared with this process.
/// @throws std::runtime_error as runTool does.
[[nodiscard]] std::string runToolOutput(const std::filesystem::path& tool, const std::vector<std::string>& args);

}  // namespace llmfw::setup
