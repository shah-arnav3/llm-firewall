#pragma once
// The install manifest, the LaunchAgent templates and launchd control used by `llmfw-setup install`.

#include <sys/types.h>
#include <unistd.h>

#include <filesystem>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace llmfw::setup {

/// What `llmfw-setup install` created or adopted, so uninstall reverses exactly that
/// and nothing else. Stored as JSON at InstallPaths::manifest, mode 0600.
struct InstallManifest {
  int version = 1;
  /// The CA trusted in the login keychain, created or adopted by install; empty if none.
  std::string ca_sha256_fingerprint;
  std::vector<std::filesystem::path> created_files;
  std::vector<std::filesystem::path> created_dirs;
  std::vector<std::string> loaded_agents;  ///< launchd labels bootstrapped into gui/<uid>.

  bool operator==(const InstallManifest&) const = default;
};

/// @return the manifest, or nullopt if the file does not exist.
/// @throws std::runtime_error if the file cannot be read, is not valid JSON, lacks a
///         field, or has a version other than 1.
[[nodiscard]] std::optional<InstallManifest> readManifest(const std::filesystem::path& path);

/// Writes the manifest atomically with mode 0600.
/// @throws std::system_error on an I/O error.
void writeManifest(const InstallManifest& manifest, const std::filesystem::path& path);

/// Replaces each `@NAME@` token in a plist template with its value, escaped for XML so
/// a path holding `&` or `<` cannot break the plist. The tokens the templates in
/// launchd/ use are @BIN_DIR@, @CONFIG@, @LOGS_DIR@, @JAVA@ and @COLLECTOR_DIST@.
/// @throws std::invalid_argument if a token is left without a value, which catches a
///         misspelled token before a broken plist reaches launchd.
[[nodiscard]] std::string renderTemplate(std::string text, const std::vector<std::pair<std::string, std::string>>& vars);

/// The user's LaunchAgents in their GUI session domain (gui/<uid>), controlled with
/// `launchctl`, which runs without a shell. Nothing here needs sudo.
class LaunchAgents {
 public:
  /// @param launchctl the tool to run; tests pass a fake one.
  /// @param uid       the user whose GUI domain the agents belong to.
  explicit LaunchAgents(std::filesystem::path launchctl = "/bin/launchctl", uid_t uid = ::getuid());

  /// `launchctl bootstrap gui/<uid> <plist>`: loads the agent, which starts it when the
  /// plist sets RunAtLoad.
  /// @throws std::runtime_error if launchctl fails, for example because the agent is
  ///         already loaded or the plist is invalid.
  void bootstrap(const std::filesystem::path& plist) const;

  /// `launchctl bootout gui/<uid>/<label>`, which stops and unloads the agent.
  /// @return false if the agent was not loaded, which is not an error.
  /// @throws std::runtime_error if launchctl fails on a loaded agent.
  bool bootout(const std::string& label) const;

  /// Whether the agent is loaded: `launchctl print gui/<uid>/<label>` exits 0, its
  /// output discarded. It changes nothing.
  [[nodiscard]] bool isLoaded(const std::string& label) const;

 private:
  std::filesystem::path launchctl_;
  std::string domain_;  ///< "gui/<uid>"
};

}  // namespace llmfw::setup
