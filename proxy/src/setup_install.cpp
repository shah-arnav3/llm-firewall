#include "llmfw/setup_install.hpp"

#include <yaml-cpp/yaml.h>

#include <cstdio>
#include <regex>
#include <stdexcept>
#include <system_error>
#include <utility>

#include "llmfw/fs_util.hpp"
#include "llmfw/setup_process.hpp"

namespace llmfw::setup {
namespace {

/// A JSON string literal. Control characters become \u escapes; everything else,
/// including non-ASCII UTF-8, is kept as is.
std::string jsonString(const std::string& value) {
  std::string out = "\"";
  for (const char c : value) {
    if (c == '"' || c == '\\') {
      out += '\\';
      out += c;
    } else if (static_cast<unsigned char>(c) < 0x20) {
      char escaped[8];
      std::snprintf(escaped, sizeof escaped, "\\u%04x", static_cast<unsigned>(static_cast<unsigned char>(c)));
      out += escaped;
    } else {
      out += c;
    }
  }
  return out + '"';
}

template <typename Strings>
std::string jsonArray(const Strings& values) {
  std::string out = "[";
  for (const auto& value : values) {
    out += (out.size() > 1 ? ",\n    " : "\n    ") + jsonString(std::string(value));
  }
  return out + (out.size() > 1 ? "\n  ]" : "]");
}

std::string xmlEscape(const std::string& value) {
  std::string out;
  for (const char c : value) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      case '\'': out += "&apos;"; break;
      default: out += c;
    }
  }
  return out;
}

}  // namespace

std::optional<InstallManifest> readManifest(const std::filesystem::path& path) {
  if (!std::filesystem::exists(std::filesystem::symlink_status(path))) {
    return std::nullopt;
  }
  try {
    // JSON is a subset of YAML, so the YAML parser the config already uses reads it.
    const YAML::Node root = YAML::LoadFile(path.string());
    InstallManifest manifest;
    manifest.version = root["version"].as<int>();
    if (manifest.version != 1) {
      throw std::runtime_error("unsupported version " + std::to_string(manifest.version));
    }
    manifest.ca_sha256_fingerprint = root["ca_sha256_fingerprint"].as<std::string>();
    for (const YAML::Node& file : root["created_files"]) {
      manifest.created_files.emplace_back(file.as<std::string>());
    }
    for (const YAML::Node& dir : root["created_dirs"]) {
      manifest.created_dirs.emplace_back(dir.as<std::string>());
    }
    for (const YAML::Node& agent : root["loaded_agents"]) {
      manifest.loaded_agents.push_back(agent.as<std::string>());
    }
    return manifest;
  } catch (const YAML::Exception& e) {
    throw std::runtime_error(path.string() + ": not a valid install manifest: " + e.what());
  }
}

void writeManifest(const InstallManifest& manifest, const std::filesystem::path& path) {
  std::vector<std::string> files;
  std::vector<std::string> dirs;
  for (const auto& f : manifest.created_files) files.push_back(f.string());
  for (const auto& d : manifest.created_dirs) dirs.push_back(d.string());
  const std::string json = "{\n  \"version\": " + std::to_string(manifest.version) + ",\n  \"ca_sha256_fingerprint\": " +
                           jsonString(manifest.ca_sha256_fingerprint) + ",\n  \"created_files\": " + jsonArray(files) +
                           ",\n  \"created_dirs\": " + jsonArray(dirs) + ",\n  \"loaded_agents\": " +
                           jsonArray(manifest.loaded_agents) + "\n}\n";
  writeFileAtomically(path, json, 0600);
}

std::string renderTemplate(std::string text, const std::vector<std::pair<std::string, std::string>>& vars) {
  for (const auto& [name, value] : vars) {
    const std::string token = "@" + name + "@";
    const std::string escaped = xmlEscape(value);
    for (std::size_t at = text.find(token); at != std::string::npos; at = text.find(token, at + escaped.size())) {
      text.replace(at, token.size(), escaped);
    }
  }
  std::smatch left;
  if (std::regex_search(text, left, std::regex("@[A-Z_]+@"))) {
    throw std::invalid_argument("template token " + left.str() + " has no value");
  }
  return text;
}

LaunchAgents::LaunchAgents(std::filesystem::path launchctl, uid_t uid)
    : launchctl_(std::move(launchctl)), domain_("gui/" + std::to_string(uid)) {}

void LaunchAgents::bootstrap(const std::filesystem::path& plist) const {
  runTool(launchctl_, {"bootstrap", domain_, plist.string()});
}

bool LaunchAgents::bootout(const std::string& label) const {
  if (!isLoaded(label)) {
    return false;
  }
  runTool(launchctl_, {"bootout", domain_ + "/" + label});
  return true;
}

bool LaunchAgents::isLoaded(const std::string& label) const {
  return runToolStatus(launchctl_, {"print", domain_ + "/" + label}, ToolOutput::kDiscard) == 0;
}

}  // namespace llmfw::setup
