#pragma once
// The install manifest and the LaunchAgent templates used by `llmfw-setup install`.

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

}  // namespace llmfw::setup
